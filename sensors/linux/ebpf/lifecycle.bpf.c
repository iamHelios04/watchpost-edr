// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

static __always_inline struct exec_counters *get_counters(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&counters, &key);
}

enum { HAS_EXIT_STATUS = 1 << 9 };

struct signal_struct {
	unsigned int flags;
	int group_exit_code;
} __attribute__((preserve_access_index));

struct task_struct___exit {
	int exit_code;
	const struct signal_struct *signal;
} __attribute__((preserve_access_index));

/* Match wait_task_zombie() on the reviewed kernel. */
static __always_inline void read_exit_status(struct exec_record *record,
		const struct task_struct___exit *task, const struct task_struct___exit *leader)
{
	const struct signal_struct *signal = 0;
	unsigned int flags = 0;
	int status = 0;
	const unsigned int signal_group_exit = 4;

	if (!bpf_core_field_exists(task->signal) ||
	    !bpf_core_field_exists(signal->flags) ||
	    BPF_CORE_READ_INTO(&signal, task, signal) || !signal ||
	    BPF_CORE_READ_INTO(&flags, signal, flags))
		return;
	if (flags & signal_group_exit) {
		if (!bpf_core_field_exists(signal->group_exit_code) ||
		    BPF_CORE_READ_INTO(&status, signal, group_exit_code))
			return;
	} else {
		if (!leader || !bpf_core_field_exists(leader->exit_code) ||
		    BPF_CORE_READ_INTO(&status, leader, exit_code))
			return;
	}
	/* Accept a regular wait status or a fatal Linux signal (1..64). */
	if (status < 0 || status > 0xffff ||
	    ((status & 0xff) && ((status >> 8) || !(status & 0x7f) || (status & 0x7f) > 64)))
		return;
	/* The first four bytes of comm hold the status in version 3. */
	__builtin_memcpy(record->comm, &status, sizeof(status));
	record->flags |= HAS_EXIT_STATUS;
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
	record->version = kind == PROCESS_TERMINATION ? 3 : 2;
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

	if (kind == PROCESS_CREATION)
		read_parent(record, task);
	else
		read_exit_status(record, (const void *)task, (const void *)leader);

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
