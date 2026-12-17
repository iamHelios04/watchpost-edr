// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "process_record.h"

/* Address family values in the Linux socket ABI. */
#define HELIOS_AF_INET 2
#define HELIOS_AF_INET6 10

struct network_connect_record {
	__u64 monotonic_ns;
	__u64 cgroup;
	__u64 start_boottime_ns;
	__u32 tgid;
	__u32 peer_scope_id;
	__u16 version;
	__u16 size;
	__u16 family;
	__u16 port;
	__u8 address[16];
	__u8 has_start;
	__u8 reserved[3];
	__u32 error_number;
};
_Static_assert(sizeof(struct network_connect_record) == 64, "network record size");
_Static_assert(__builtin_offsetof(struct network_connect_record, address) == 40, "address offset");

_Static_assert(__builtin_offsetof(struct network_connect_record, error_number) == 60, "return offset");
const volatile __u32 network_results = 0;
const volatile __u64 network_cgroup = 0;

SEC("fexit/inet_stream_connect")
int observe_network_connect(const __u64 *ctx)
{
	__u64 id = bpf_get_current_cgroup_id();
	__s32 result = (__s32)ctx[4];
	if (!network_cgroup || id != network_cgroup || (result && !network_results) ||
	    result > 0 || result < -4095)
		return 0;
	const void *peer = (const void *)ctx[1];
	int length = (__s32)ctx[2];
	__u32 key = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &key);
	if (!stats)
		return 0;

	__u16 family = 0, port = 0;
	__u8 address[16] = {};
	__u32 scope = 0;
	if (length < (int)sizeof(family) || bpf_probe_read_kernel(&family, sizeof(family), peer))
		goto unavailable;
	if (family == HELIOS_AF_INET) {
		struct sockaddr_in remote = {};
		if (length < (int)sizeof(remote) || bpf_probe_read_kernel(&remote, sizeof(remote), peer))
			goto unavailable;
		port = bpf_ntohs(remote.sin_port);
		__builtin_memcpy(address, &remote.sin_addr, sizeof(remote.sin_addr));
	} else if (family == HELIOS_AF_INET6) {
		struct sockaddr_in6 remote = {};
		if (length < (int)sizeof(remote) || bpf_probe_read_kernel(&remote, sizeof(remote), peer))
			goto unavailable;
		port = bpf_ntohs(remote.sin6_port);
		scope = remote.sin6_scope_id;
		__builtin_memcpy(address, &remote.sin6_addr, sizeof(remote.sin6_addr));
	} else {
		return 0;
	}
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!port || !tgid || tgid > 0x7fffffffU)
		goto unavailable;
	__sync_fetch_and_add(&stats->hits, 1);
	__u64 now = bpf_ktime_get_ns();
	struct network_connect_record *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
	if (!record) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(record, 0, sizeof(*record));
	record->version = result ? 2 : 1;
	record->error_number = -result;
	record->size = sizeof(*record);
	record->monotonic_ns = now;
	record->cgroup = id;
	record->tgid = tgid;
	record->peer_scope_id = scope;
	record->family = family;
	record->port = port;
	__builtin_memcpy(record->address, address, sizeof(record->address));
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *leader = 0;
	__u64 start = 0;
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&start, leader, start_boottime) && start) {
		record->start_boottime_ns = start;
		record->has_start = 1;
	}
	bpf_ringbuf_submit(record, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
unavailable:
	__sync_fetch_and_add(&stats->hits, 1);
	__sync_fetch_and_add(&stats->discarded, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
