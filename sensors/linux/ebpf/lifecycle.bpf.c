// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

struct task_struct {
	int pid;
	int tgid;
	const struct task_struct *real_parent;
	const struct task_struct *group_leader;
	__u64 start_boottime;
} __attribute__((preserve_access_index));

static __always_inline struct exec_counters *get_counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&counters, &key);
}

static __always_inline void write_lifecycle(struct exec_counters *stats, __u32 pid,
		__u32 kind, const struct task_struct *task)
{
	__sync_fetch_and_add(&stats->hits, 1);
	__u64 now = bpf_ktime_get_ns();
	struct exec_record *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
	if (!record) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return;
	}
	__builtin_memset(record, 0, sizeof(*record));
	record->version = 1;
	record->size = sizeof(*record);
	record->monotonic_ns = now;
	record->pid = pid;
	record->flags = kind;

	const struct task_struct *leader = task;
	if (kind == PROCESS_TERMINATION &&
	    BPF_CORE_READ_INTO(&leader, task, group_leader))
		leader = 0;
	__u64 start = 0;
	if (leader && !BPF_CORE_READ_INTO(&start, leader, start_boottime) && start) {
		record->start_boottime_ns = start;
		record->flags |= HAS_START;
	}

	if (kind == PROCESS_CREATION) {
		const struct task_struct *parent = 0;
		int ppid = -1;
		if (!BPF_CORE_READ_INTO(&parent, task, real_parent) && parent &&
		    !BPF_CORE_READ_INTO(&ppid, parent, tgid) && ppid >= 0) {
			record->ppid = ppid;
			record->flags |= HAS_PARENT;
		}
	}

	bpf_ringbuf_submit(record, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
}

SEC("raw_tp/sched_process_fork")
int observe_creation(const struct bpf_raw_tracepoint_args *ctx)
{
	const struct task_struct *child = (const void *)ctx->args[1];
	int tgid = 0, tid = 0;
	struct exec_counters *stats = get_counters();
	if (!stats)
		return 0;
	if (BPF_CORE_READ_INTO(&tgid, child, tgid) ||
	    BPF_CORE_READ_INTO(&tid, child, pid) || tgid <= 0 || tid <= 0) {
		__sync_fetch_and_add(&stats->hits, 1);
		__sync_fetch_and_add(&stats->discarded, 1);
		return 0;
	}
	if (tid == tgid)
		write_lifecycle(stats, tgid, PROCESS_CREATION, child);
	return 0;
}

SEC("fentry/taskstats_exit")
int observe_termination(const __u64 *ctx)
{
	/* do_exit supplies the result of decrementing the group's live count. */
	if (!(__u32)ctx[1])
		return 0;
	const struct task_struct *task = (const void *)ctx[0];
	struct exec_counters *stats = get_counters();
	if (!stats)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!tgid || tgid > 0x7fffffffU) {
		__sync_fetch_and_add(&stats->hits, 1);
		__sync_fetch_and_add(&stats->discarded, 1);
		return 0;
	}
	write_lifecycle(stats, tgid, PROCESS_TERMINATION, task);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
