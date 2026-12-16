// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

enum { IPC_PAIR = 1, UTS_CREATED, MODULE_FORMED, MODULE_TEARDOWN, NETNS_CREATED, IPC_PIPE };
struct ns_common { unsigned int inum; } __attribute__((preserve_access_index));
struct uts_namespace { struct ns_common ns; } __attribute__((preserve_access_index));
struct net { struct ns_common ns; } __attribute__((preserve_access_index));
struct nsproxy { struct uts_namespace *uts_ns; struct net *net_ns; } __attribute__((preserve_access_index));
struct task_struct___uts { struct nsproxy *nsproxy; } __attribute__((preserve_access_index));
struct module { char name[56]; } __attribute__((preserve_access_index));

struct activity_record {
	__u64 clock, cgroup, start;
	__u32 tgid, value;
	__u16 version, size;
	__u8 kind, reserved[3];
	char name[48];
};
_Static_assert(sizeof(struct activity_record) == 88, "activity record size");
_Static_assert(__builtin_offsetof(struct activity_record, name) == 40, "activity name offset");

const volatile __u64 ipc_scope = 0, namespace_scope = 0, module_scope = 0, netns_scope = 0, pipe_scope = 0;

static __always_inline struct exec_counters *activity_stats(void)
{
	__u32 key = 0;
	return bpf_map_lookup_elem(&counters, &key);
}

static __always_inline int activity(__u64 scope, __u8 kind, __u32 value, const struct module *mod)
{
	struct exec_counters *stats = activity_stats();
	if (!stats)
		return 0;
	__sync_fetch_and_add(&stats->hits, 1);
	__u32 pid = bpf_get_current_pid_tgid() >> 32;
	if (!pid || pid > 0x7fffffffU) {
		__sync_fetch_and_add(&stats->discarded, 1);
		return 0;
	}
	__u64 clock = bpf_ktime_get_ns();
	struct activity_record *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(event, 0, sizeof(*event));
	event->clock = clock;
	event->cgroup = scope;
	event->tgid = pid;
	event->value = value;
	event->kind = kind;
	event->version = 1;
	event->size = sizeof(*event);
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *leader = 0;
	__u64 start = 0;
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&start, leader, start_boottime) && start)
		event->start = start;
	if (mod) {
		long size = BPF_CORE_READ_STR_INTO(&event->name, mod, name);
		if (size <= 1 || size >= (long)sizeof(event->name))
			__builtin_memset(event->name, 0, sizeof(event->name));
	}
	bpf_ringbuf_submit(event, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
}

SEC("fexit/__sys_socketpair")
int observe_socketpair(const __u64 *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	/* Linux AF_UNIX is 1. Strip SOCK_CLOEXEC and SOCK_NONBLOCK. */
	__u32 type = ctx[1] & 0xf;
	if (!ipc_scope || scope != ipc_scope || (__s32)ctx[4] || (__s32)ctx[0] != 1 ||
	    (type != 1 && type != 2 && type != 5))
		return 0;
	return activity(scope, IPC_PAIR, type, 0);
}

SEC("fexit/ksys_unshare")
int observe_uts_unshare(const __u64 *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	/* UAPI CLONE_NEWUTS. */
	if (!namespace_scope || scope != namespace_scope || (__s32)ctx[1] || !(ctx[0] & 0x04000000))
		return 0;
	const struct task_struct___uts *task = (const void *)bpf_get_current_task();
	const struct nsproxy *proxy = 0;
	const struct uts_namespace *uts = 0;
	__u32 inode = 0;
	if (BPF_CORE_READ_INTO(&proxy, task, nsproxy) || !proxy ||
	    BPF_CORE_READ_INTO(&uts, proxy, uts_ns) || !uts ||
	    BPF_CORE_READ_INTO(&inode, uts, ns.inum) || !inode) {
		struct exec_counters *stats = activity_stats();
		if (stats) {
			__sync_fetch_and_add(&stats->hits, 1);
			__sync_fetch_and_add(&stats->discarded, 1);
		}
		return 0;
	}
	return activity(scope, UTS_CREATED, inode, 0);
}

SEC("fexit/ksys_unshare")
int observe_netns_unshare(const __u64 *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	/* UAPI CLONE_NEWNET. */
	if (!netns_scope || scope != netns_scope || (__s32)ctx[1] || !(ctx[0] & 0x40000000))
		return 0;
	const struct task_struct___uts *task = (const void *)bpf_get_current_task();
	const struct nsproxy *proxy = 0;
	const struct net *net = 0;
	__u32 inode = 0;
	if (BPF_CORE_READ_INTO(&proxy, task, nsproxy) || !proxy ||
	    BPF_CORE_READ_INTO(&net, proxy, net_ns) || !net ||
	    BPF_CORE_READ_INTO(&inode, net, ns.inum) || !inode) {
		struct exec_counters *stats = activity_stats();
		if (stats) {
			__sync_fetch_and_add(&stats->hits, 1);
			__sync_fetch_and_add(&stats->discarded, 1);
		}
		return 0;
	}
	return activity(scope, NETNS_CREATED, inode, 0);
}

SEC("fexit/do_pipe2")
int observe_pipe(const __u64 *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	if (!pipe_scope || scope != pipe_scope || (__s32)ctx[2])
		return 0;
	return activity(scope, IPC_PIPE, 0, 0);
}

SEC("raw_tp/module_load")
int observe_module_formed(const struct bpf_raw_tracepoint_args *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	if (!module_scope || scope != module_scope)
		return 0;
	return activity(scope, MODULE_FORMED, 0, (const void *)ctx->args[0]);
}

SEC("raw_tp/module_free")
int observe_module_teardown(const struct bpf_raw_tracepoint_args *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	if (!module_scope || scope != module_scope)
		return 0;
	return activity(scope, MODULE_TEARDOWN, 0, (const void *)ctx->args[0]);
}

char LICENSE[] SEC("license") = "GPL";
