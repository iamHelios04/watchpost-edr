// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/mman.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

struct memory_record {
	__u64 monotonic_ns, cgroup, start_boottime_ns, length;
	__u32 tgid, protection;
	__u16 version, size;
	__u32 reserved;
};
_Static_assert(sizeof(struct memory_record) == 48, "memory record size");

/* Distinguish this 48-byte ABI from the 48-byte file ABI by size instead. */
struct memory_sample {
	struct memory_record event;
	__u64 reserved;
};
_Static_assert(sizeof(struct memory_sample) == 56, "memory sample size");
const volatile __u64 memory_cgroup = 0;

SEC("fexit/do_mprotect_pkey")
int observe_memory_protection(const __u64 *ctx)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	if (!memory_cgroup || cgroup != memory_cgroup || (__s32)ctx[4] != 0 || !ctx[1])
		return 0;
	__u32 key = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &key);
	if (!stats)
		return 0;
	__sync_fetch_and_add(&stats->hits, 1);
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!tgid || tgid > 0x7fffffffU || ctx[2] & ~(__u64)(PROT_READ | PROT_WRITE | PROT_EXEC | PROT_GROWSDOWN | PROT_GROWSUP)) {
		__sync_fetch_and_add(&stats->discarded, 1);
		return 0;
	}
	__u64 now = bpf_ktime_get_ns();
	struct memory_sample *sample = bpf_ringbuf_reserve(&events, sizeof(*sample), 0);
	if (!sample) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(sample, 0, sizeof(*sample));
	struct memory_record *record = &sample->event;
	record->monotonic_ns = now;
	record->cgroup = cgroup;
	record->length = ctx[1];
	record->tgid = tgid;
	record->protection = ctx[2];
	record->version = 1;
	record->size = sizeof(*sample);
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *leader = 0;
	__u64 start = 0;
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&start, leader, start_boottime) && start)
		record->start_boottime_ns = start;
	bpf_ringbuf_submit(sample, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
