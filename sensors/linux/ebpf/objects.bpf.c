// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/stat.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "process_record.h"

#define CORE __attribute__((preserve_access_index))
struct super_block { __u32 s_dev; } CORE;
struct inode { unsigned long i_ino; __u16 i_mode; struct super_block *i_sb; } CORE;
struct file { struct inode *f_inode; } CORE;
struct dentry { struct inode *d_inode; } CORE;
struct renamedata { struct dentry *old_dentry; } CORE;
struct iattr { unsigned int ia_valid; } CORE;
struct cookie_counter { long long counter; };
struct sock_common { struct cookie_counter skc_cookie; __u16 skc_family, skc_num, skc_dport; __u8 skc_state; } CORE;
struct sock { struct sock_common __sk_common; __u16 sk_protocol; } CORE;
struct socket { struct sock *sk; short type; } CORE;
struct kernel_gid { __u32 val; };
struct group_info { int ngroups; struct kernel_gid gid[]; } CORE;
struct kuid_t { __u32 val; };
struct cred { struct kuid_t euid; struct group_info *group_info; } CORE;
struct task_struct___subject { const struct cred *cred; } CORE;
struct ns_common { unsigned int inum; } CORE;
struct mnt_namespace { struct ns_common ns; } CORE;
struct ipc_namespace { struct ns_common ns; } CORE;
struct net { struct ns_common ns; } CORE;
struct uts_namespace { struct ns_common ns; } CORE;
struct cgroup_namespace { struct ns_common ns; } CORE;
struct pid_namespace { struct ns_common ns; } CORE;
struct time_namespace { struct ns_common ns; } CORE;
struct nsproxy {
	struct mnt_namespace *mnt_ns;
	struct ipc_namespace *ipc_ns;
	struct net *net_ns;
	struct uts_namespace *uts_ns;
	struct cgroup_namespace *cgroup_ns;
	struct pid_namespace *pid_ns_for_children;
	struct time_namespace *time_ns, *time_ns_for_children;
} CORE;

const volatile __u64 mutation_scope, socket_scope, context_scope, evidence_scope, tcp_flow_scope;

// Arguments are scalar attributes only. Never submit kernel pointers,
// paths, memory addresses, payload bytes or command-line arguments.
struct object_sample {
	__u64 time, scope, start, value;
	__u32 pid, kind, a, b, c, d;
	__u16 version, size;
	__u32 reserved[2];
	__u32 pad;
};
_Static_assert(sizeof(struct object_sample) == 72, "object ABI");

static __always_inline void identify_current(struct object_sample *s)
{
	s->pid = bpf_get_current_pid_tgid() >> 32;
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *leader = 0;
	__u64 start = 0;
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&start, leader, start_boottime))
		s->start = start;
}

static __always_inline int submit_identified(struct object_sample *s, int invalid)
{
	__u32 zero = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &zero);
	if (!stats)
		return 0;
	__sync_fetch_and_add(&stats->hits, 1);
	if (invalid || !s->pid || s->pid > 0x7fffffff) {
		__sync_fetch_and_add(&stats->discarded, 1);
		return 0;
	}
	if (!s->time)
		s->time = bpf_ktime_get_ns();
	if (!s->version)
		s->version = 1;
	s->size = sizeof(*s);
	if (bpf_ringbuf_output(&events, s, sizeof(*s), 0))
		__sync_fetch_and_add(&stats->reservation_failures, 1);
	else
		__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
}

static __always_inline int submit(struct object_sample *s, int invalid)
{
	if (!invalid)
		identify_current(s);
	return submit_identified(s, invalid);
}

#define SCOPED(scope_id, op) \
	struct object_sample s = { .scope = bpf_get_current_cgroup_id(), .kind = op }; \
	if (!(scope_id) || s.scope != (scope_id)) return 0

static __always_inline int file_sample(const __u64 *ctx, __u32 op)
{
	SCOPED(mutation_scope, op);
	const struct inode *inode = 0;
	const struct dentry *entry = 0;
	__u16 mode = 0;
	if (op >= 5) {
		long result = op <= 6 ? (long)ctx[5] : (long)ctx[4];
		if (result <= 0)
			return 0;
		const struct file *f = (const void *)ctx[0];
		if (BPF_CORE_READ_INTO(&inode, f, f_inode))
			return submit(&s, 1);
		s.b = result;
		if ((__u64)result != s.b)
			return submit(&s, 1);
	} else {
		if (op == 1) {
			const struct renamedata *rd = (const void *)ctx[0];
			if (BPF_CORE_READ_INTO(&entry, rd, old_dentry))
				return submit(&s, 1);
		} else if (op == 2) {
			entry = (const void *)ctx[2];
		} else if (op == 3) {
			entry = (const void *)ctx[0];
		} else {
			entry = (const void *)ctx[1];
			const struct iattr *attr = (const void *)ctx[2];
			if (BPF_CORE_READ_INTO(&s.b, attr, ia_valid))
				return submit(&s, 1);
		}
		if (!entry || BPF_CORE_READ_INTO(&inode, entry, d_inode))
			return submit(&s, 1);
	}
	if (!inode || BPF_CORE_READ_INTO(&mode, inode, i_mode))
		return submit(&s, 1);
	if ((mode & S_IFMT) != S_IFREG)
		return 0;
	if (BPF_CORE_READ_INTO(&s.value, inode, i_ino) || !s.value ||
	    BPF_CORE_READ_INTO(&s.a, inode, i_sb, s_dev))
		return submit(&s, 1);
	return submit(&s, 0);
}

#define FILE_HOOK(section, name, op) \
	SEC(section) int name(const __u64 *ctx) { return file_sample(ctx, op); }
FILE_HOOK("fentry/vfs_rename", file_rename, 1)
FILE_HOOK("fentry/vfs_unlink", file_unlink, 2)
FILE_HOOK("fentry/vfs_link", file_link, 3)
FILE_HOOK("fentry/notify_change", file_attr, 4)
FILE_HOOK("fexit/vfs_readv", file_readv, 5)
FILE_HOOK("fexit/vfs_writev", file_writev, 6)
FILE_HOOK("fexit/vfs_iter_read", file_iter_read, 7)
FILE_HOOK("fexit/vfs_iter_write", file_iter_write, 8)

static __always_inline int sock_sample(const __u64 *ctx, __u32 op, int result)
{
	SCOPED(socket_scope, op);
	if (result < 0)
		return 0;
	const struct sock *sk = 0;
	if (op == 16 || op == 14 || op == 36) {
		sk = (const void *)ctx[0];
	} else {
		const struct socket *sock = (const void *)ctx[op == 12 ? 1 : 0];
		if (!sock || BPF_CORE_READ_INTO(&sk, sock, sk))
			return submit(&s, 1);
		if (op >= 18) {
			short type = 0;
			if (BPF_CORE_READ_INTO(&type, sock, type))
				return submit(&s, 1);
			if (type != 1 && type != 2 && type != 5)
				return 0;
			s.a = type;
			return submit(&s, 0);
		}
	}
	__u16 family = 0, protocol = 0, port = 0, peer = 0;
	if (!sk || BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family))
		return submit(&s, 1);
	if (family != 2 && family != 10)
		return 0;
	if (BPF_CORE_READ_INTO(&protocol, sk, sk_protocol))
		return submit(&s, 1);
	if (protocol != 6 && protocol != 17)
		return 0;
	/* The IPv6 entry point may call IPv4 for mapped peers. Count the
	 * outer operation once and describe the socket's address family. */
	if ((op == 14 && family != 2) || (op == 36 && family != 10))
		return 0;
	if ((op == 14 || op == 15 || op == 36) && protocol != 17)
		return 0;
	if (BPF_CORE_READ_INTO(&port, sk, __sk_common.skc_num) ||
	    BPF_CORE_READ_INTO(&peer, sk, __sk_common.skc_dport))
		return submit(&s, 1);
	s.a = family;
	s.b = protocol;
	s.c = port;
	s.d = bpf_ntohs(peer);
	if (op == 14 || op == 15 || op == 36)
		s.value = result;
	return submit(&s, 0);
}

#define SOCK_HOOK(hook, name, op, argc) \
	SEC("fexit/" #hook) int name(const __u64 *ctx) { return sock_sample(ctx, op, (int)ctx[argc]); }
SOCK_HOOK(inet_bind, socket_bind4, 9, 3)
SOCK_HOOK(inet6_bind, socket_bind6, 10, 3)
SOCK_HOOK(inet_listen, socket_listen, 11, 2)
SOCK_HOOK(inet_accept, socket_accept, 12, 4)
SOCK_HOOK(inet_shutdown, socket_shutdown, 13, 2)
SOCK_HOOK(udp_sendmsg, udp_send, 14, 3)
SOCK_HOOK(udpv6_sendmsg, udp6_send, 36, 3)
SOCK_HOOK(sock_recvmsg, udp_receive, 15, 3)
SEC("fentry/tcp_close")
int socket_close(const __u64 *ctx) { return sock_sample(ctx, 16, 0); }
SOCK_HOOK(inet_stream_connect, socket_connect, 17, 4)
SOCK_HOOK(unix_bind, local_bind, 18, 3)
SOCK_HOOK(unix_stream_connect, local_connect, 19, 4)
SOCK_HOOK(unix_dgram_connect, local_datagram, 20, 4)

static __always_inline int cred_sample(const __u64 *ctx, __u32 op)
{
	SCOPED(context_scope, op);
	const struct task_struct___subject *task = (const void *)bpf_get_current_task();
	const struct cred *old = 0, *next = (const void *)ctx[0];
	if (!next || BPF_CORE_READ_INTO(&old, task, cred) || !old ||
	    BPF_CORE_READ_INTO(&s.a, old, euid.val) ||
	    BPF_CORE_READ_INTO(&s.b, next, euid.val) ||
	    BPF_CORE_READ_INTO(&s.c, old, group_info, ngroups) ||
	    BPF_CORE_READ_INTO(&s.d, next, group_info, ngroups) ||
	    s.c > 65536 || s.d > 65536)
		return submit(&s, 1);
	return submit(&s, 0);
}
SEC("fentry/override_creds")
int cred_override(const __u64 *ctx) { return cred_sample(ctx, 21); }
SEC("fentry/revert_creds")
int cred_restore(const __u64 *ctx) { return cred_sample(ctx, 22); }
SEC("fentry/commit_creds")
int cred_groups(const __u64 *ctx) { return cred_sample(ctx, 23); }

SEC("fexit/vm_mmap_pgoff")
int mapping(const __u64 *ctx)
{
	SCOPED(context_scope, 24);
	if (ctx[6] >= (__u64)-4095)
		return 0;
	s.value = ctx[2];
	s.a = ctx[3] & 7;
	s.b = ctx[4] & 0x20 ? 1 : 0;
	return submit(&s, !s.value);
}

static __always_inline int time_namespace_inode(const struct time_namespace *ns, __u32 *inum)
{
	return ns && (BPF_CORE_READ_INTO(inum, ns, ns.inum) || !*inum);
}

SEC("fentry/switch_task_namespaces")
int ns_switch(const __u64 *ctx)
{
	SCOPED(context_scope, 25);
	const struct nsproxy *next = (const void *)ctx[1];
	if (!next || ctx[0] != bpf_get_current_task())
		return 0;
	if (BPF_CORE_READ_INTO(&s.a, next, mnt_ns, ns.inum) ||
	    BPF_CORE_READ_INTO(&s.b, next, ipc_ns, ns.inum) ||
	    BPF_CORE_READ_INTO(&s.c, next, net_ns, ns.inum) ||
	    BPF_CORE_READ_INTO(&s.d, next, uts_ns, ns.inum))
		return submit(&s, 1);
	__u32 cgroup = 0, pid_children = 0;
	if ((bpf_core_field_exists(next->cgroup_ns->ns.inum) &&
	     (BPF_CORE_READ_INTO(&cgroup, next, cgroup_ns, ns.inum) || !cgroup)) ||
	    (bpf_core_field_exists(next->pid_ns_for_children->ns.inum) &&
	     (BPF_CORE_READ_INTO(&pid_children, next, pid_ns_for_children, ns.inum) || !pid_children)))
		return submit(&s, 1);
	if (bpf_core_field_exists(next->time_ns->ns.inum) &&
	    bpf_core_field_exists(next->time_ns_for_children->ns.inum)) {
		const struct time_namespace *active = 0, *children = 0;
		if (BPF_CORE_READ_INTO(&active, next, time_ns) ||
		    BPF_CORE_READ_INTO(&children, next, time_ns_for_children) ||
		    time_namespace_inode(active, &s.reserved[0]) ||
		    time_namespace_inode(children, &s.reserved[1]))
			return submit(&s, 1);
	}
	s.value = ((__u64)pid_children << 32) | cgroup;
	s.version = 2;
	return submit(&s, 0);
}

// TCP states from Linux include/net/tcp_states.h.
enum { FLOW_SYN_SENT = 2, FLOW_CLOSE = 7, FLOW_MAX_STATE = 12 };

struct tcp_flow_origin {
	__u64 opened, start;
	__u32 pid;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2048);
	__type(key, __u64);
	__type(value, struct tcp_flow_origin);
} tcp_origins SEC(".maps");

// The opening transition runs in the active opener's context. Subsequent
// transitions can run in softirq context or another process. Keep the opener
// identity across those transitions and always release on observed TCP_CLOSE.
SEC("fentry/tcp_set_state")
int tcp_flow_state(const __u64 *ctx)
{
	const struct sock *sk = (const void *)ctx[0];
	__u32 next = (__u32)ctx[1];
	__u64 scope = tcp_flow_scope;
	if (!scope || !sk)
		return 0;

	__u8 previous = 0;
	__u64 cookie = 0;
	struct object_sample s = { .scope = scope, .kind = 37 };
	__u64 opened = 0;

	if (next == FLOW_SYN_SENT) {
		if (bpf_get_current_cgroup_id() != scope)
			return 0;
		if (BPF_CORE_READ_INTO(&previous, sk, __sk_common.skc_state))
			return submit_identified(&s, 1);
		if (previous != FLOW_CLOSE)
			return 0;

		identify_current(&s);
		cookie = bpf_get_socket_cookie((void *)sk);
		opened = bpf_ktime_get_ns();
		struct tcp_flow_origin origin = { .opened = opened, .start = s.start, .pid = s.pid };
		if (!cookie || !s.pid || s.pid > 0x7fffffff || !opened ||
		    bpf_map_update_elem(&tcp_origins, &cookie, &origin, BPF_ANY))
			return submit_identified(&s, 1);
		s.time = opened;
	} else {
		if (BPF_CORE_READ_INTO(&cookie, sk, __sk_common.skc_cookie.counter) || !cookie)
			return 0;
		struct tcp_flow_origin *origin = bpf_map_lookup_elem(&tcp_origins, &cookie);
		if (!origin)
			return 0;
		s.pid = origin->pid;
		s.start = origin->start;
		opened = origin->opened;
		if (next == FLOW_CLOSE && bpf_map_delete_elem(&tcp_origins, &cookie))
			return submit_identified(&s, 1);
		if (BPF_CORE_READ_INTO(&previous, sk, __sk_common.skc_state))
			return submit_identified(&s, 1);
		if (previous == next)
			return 0;
	}

	s.value = cookie;
	s.a = previous;
	s.b = next;
	s.c = (__u32)opened;
	s.d = (__u32)(opened >> 32);
	return submit_identified(&s, !previous || previous > FLOW_MAX_STATE || !next || next > FLOW_MAX_STATE);
}

char LICENSE[] SEC("license") = "GPL";

/* Evidence is an independent opt-in scope. All entry probes represent
 * requests or checks, never authorization decisions. */
static __always_inline int file_identity(struct object_sample *s, const struct inode *inode, __u16 expected)
{
	__u16 mode = 0;
	if (!inode || BPF_CORE_READ_INTO(&mode, inode, i_mode))
		return submit(s, 1);
	if ((mode & S_IFMT) != expected)
		return 0;
	if (BPF_CORE_READ_INTO(&s->value, inode, i_ino) || !s->value ||
	    BPF_CORE_READ_INTO(&s->a, inode, i_sb, s_dev))
		return submit(s, 1);
	return submit(s, 0);
}

SEC("fentry/filp_flush")
int file_close_request(const __u64 *ctx)
{
	SCOPED(evidence_scope, 26);
	const struct file *file = (const void *)ctx[0];
	const struct inode *inode = 0;
	if (BPF_CORE_READ_INTO(&inode, file, f_inode))
		return submit(&s, 1);
	return file_identity(&s, inode, S_IFREG);
}

SEC("fentry/fifo_open")
int fifo_request(const __u64 *ctx)
{
	SCOPED(evidence_scope, 27);
	return file_identity(&s, (const void *)ctx[0], S_IFIFO);
}

SEC("fentry/security_bpf")
int bpf_check(const __u64 *ctx)
{
	SCOPED(evidence_scope, 28);
	s.a = ctx[0];
	return submit(&s, 0);
}

struct kern_ipc_perm { int id; } CORE;
SEC("fentry/security_shm_shmat")
int shm_check(const __u64 *ctx)
{
	SCOPED(evidence_scope, 29);
	const struct kern_ipc_perm *perm = (const void *)ctx[0];
	if (BPF_CORE_READ_INTO(&s.a, perm, id) || s.a > 0x7fffffff)
		return submit(&s, 1);
	return submit(&s, 0);
}

SEC("fentry/access_process_vm")
int remote_request(const __u64 *ctx)
{
	SCOPED(evidence_scope, 30);
	const struct task_struct *target = (const void *)ctx[0];
	if (BPF_CORE_READ_INTO(&s.a, target, tgid) || !s.a || s.a > 0x7fffffff)
		return submit(&s, 1);
	if (s.a == (bpf_get_current_pid_tgid() >> 32) || (int)ctx[3] <= 0)
		return 0;
	s.b = ctx[3];
	return submit(&s, 0);
}

SEC("fentry/set_groups")
int group_request(const __u64 *ctx)
{
	SCOPED(evidence_scope, 31);
	const struct group_info *groups = (const void *)ctx[1];
	int count = 0;
	if (BPF_CORE_READ_INTO(&count, groups, ngroups) || count < 0 || count > 65536)
		return submit(&s, 1);
	s.value = count;
	if ((count > 0 && BPF_CORE_READ_INTO(&s.a, groups, gid[0].val)) ||
	    (count > 1 && BPF_CORE_READ_INTO(&s.b, groups, gid[1].val)) ||
	    (count > 2 && BPF_CORE_READ_INTO(&s.c, groups, gid[2].val)) ||
	    (count > 3 && BPF_CORE_READ_INTO(&s.d, groups, gid[3].val)))
		return submit(&s, 1);
	return submit(&s, 0);
}

static __always_inline int tcp_io(const __u64 *ctx, int op, int result)
{
	SCOPED(evidence_scope, op);
	if (result <= 0)
		return 0;
	const struct sock *sk = (const void *)ctx[0];
	__u16 family = 0, local = 0, remote = 0;
	if (BPF_CORE_READ_INTO(&family, sk, __sk_common.skc_family) ||
	    BPF_CORE_READ_INTO(&local, sk, __sk_common.skc_num) ||
	    BPF_CORE_READ_INTO(&remote, sk, __sk_common.skc_dport) ||
	    BPF_CORE_READ_INTO(&s.value, sk, __sk_common.skc_cookie.counter))
		return submit(&s, 1);
	if (family != 2 && family != 10)
		return 0;
	s.a = family;
	s.b = result;
	s.c = local;
	s.d = bpf_ntohs(remote);
	return submit(&s, 0);
}
SEC("fexit/tcp_sendmsg")
int tcp_send(const __u64 *ctx) { return tcp_io(ctx, 32, (int)ctx[3]); }
SEC("fexit/tcp_recvmsg")
int tcp_receive(const __u64 *ctx) { return tcp_io(ctx, 33, (int)ctx[5]); }

/* Compare a fixed system-bus address in kernel memory. Do not emit the
 * supplied address. A path match says nothing about peer authentication. */
SEC("fentry/unix_stream_connect")
int system_bus_request(const __u64 *ctx)
{
	SCOPED(evidence_scope, 34);
	const char *addr = (const void *)ctx[1];
	__u32 len = ctx[2];
	const char expected[] = "/run/dbus/system_bus_socket";
	const char legacy[] = "/var/run/dbus/system_bus_socket";
	char path[sizeof(legacy)];
	__u16 family = 0;
	if (!addr || len < sizeof(expected) + 2 || len > 110)
		return 0;
	if (bpf_probe_read_kernel(&family, sizeof(family), addr))
		return submit(&s, 1);
	if (family != 1)
		return 0;
	if (bpf_probe_read_kernel(path, sizeof(expected), addr + 2))
		return submit(&s, 1);
	if (!__builtin_memcmp(path, expected, sizeof(expected)))
		return submit(&s, 0);
	if (len < sizeof(legacy) + 2)
		return 0;
	if (bpf_probe_read_kernel(path, sizeof(legacy), addr + 2))
		return submit(&s, 1);
	if (__builtin_memcmp(path, legacy, sizeof(legacy)))
		return 0;
	return submit(&s, 0);
}

/* An exit-entry sample for the leader, not a process death notification. */
SEC("fentry/do_exit")
int parent_snapshot(const __u64 *ctx)
{
	(void)ctx;
	SCOPED(evidence_scope, 35);
	__u64 pid = bpf_get_current_pid_tgid();
	if ((__u32)pid != (pid >> 32))
		return 0;
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *parent = 0, *leader = 0, *again = 0;
	int tgid = 0;
	if (BPF_CORE_READ_INTO(&parent, task, real_parent) || !parent ||
	    BPF_CORE_READ_INTO(&s.a, parent, tgid) || s.a > 0x7fffffff)
		return submit(&s, 1);
	if (!s.a)
		return 0;
	if (BPF_CORE_READ_INTO(&leader, parent, group_leader) || !leader ||
	    BPF_CORE_READ_INTO(&tgid, leader, tgid) || (__u32)tgid != s.a ||
	    BPF_CORE_READ_INTO(&s.value, leader, start_boottime) || !s.value ||
	    BPF_CORE_READ_INTO(&again, task, real_parent) || again != parent)
		return submit(&s, 1);
	return submit(&s, 0);
}
