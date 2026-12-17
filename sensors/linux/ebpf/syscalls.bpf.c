// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

struct syscall_trace_exit {
	long ret;
} __attribute__((preserve_access_index));

struct result_record {
	__u64 monotonic_ns, scope, start;
	__u32 pid, number, error_number;
	__u16 version, size;
};
_Static_assert(sizeof(struct result_record) == 40, "result ABI");
const volatile __u64 result_scope = 0;

/* The loader assigns a distinct cookie to each named exit tracepoint.
 * Never forward positive return values (addresses, handles or identifiers). */
SEC("tracepoint/syscalls/sys_exit_rename")
int observe_result(struct syscall_trace_exit *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	if (!result_scope || scope != result_scope)
		return 0;
	__u32 key = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &key);
	if (!stats)
		return 0;
	__sync_fetch_and_add(&stats->hits, 1);
	__u64 cookie = bpf_get_attach_cookie(ctx);
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	long result = ctx->ret;
	if (!pid || pid > 0x7fffffff || !cookie || cookie > 255 || result < -4095) {
		__sync_fetch_and_add(&stats->discarded, 1);
		return 0;
	}
	__u64 stamp = bpf_ktime_get_ns();
	struct result_record *out = bpf_ringbuf_reserve(&events, sizeof(*out), 0);
	if (!out) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(out, 0, sizeof(*out));
	out->version = 1;
	out->size = sizeof(*out);
	out->monotonic_ns = stamp;
	out->scope = scope;
	out->pid = pid;
	out->number = cookie;
	out->error_number = result < 0 ? -result : 0;
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *leader = 0;
	__u64 start = 0;
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&start, leader, start_boottime))
		out->start = start;
	bpf_ringbuf_submit(out, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
