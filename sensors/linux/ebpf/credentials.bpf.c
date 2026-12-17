// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

struct kuid_t {
	__u32 val;
};
struct kgid_t {
	__u32 val;
};
typedef struct {
	__u64 val;
} kernel_cap_t;

struct cred {
	struct kuid_t uid;
	struct kgid_t gid;
	struct kuid_t euid;
	struct kgid_t egid;
	struct kuid_t suid, fsuid;
	struct kgid_t sgid, fsgid;
	kernel_cap_t cap_ambient, cap_inheritable, cap_bset;
	kernel_cap_t cap_effective;
	kernel_cap_t cap_permitted;
} __attribute__((preserve_access_index));

struct credential_values {
	__u32 uid, gid, euid, egid;
	__u64 effective, permitted;
	__u32 suid, sgid, fsuid, fsgid;
	__u64 ambient, inheritable, bounding;
};
struct credential_record {
	__u64 monotonic_ns, cgroup, start_boottime_ns;
	__u32 tgid;
	__u16 version, size;
	struct credential_values before, next;
};
_Static_assert(sizeof(struct credential_record) == 176, "credential record size");
_Static_assert(__builtin_offsetof(struct credential_record, next) == 104, "credential value sets");

const volatile __u64 credential_cgroup = 0;

static __always_inline int read_credentials(struct credential_values *out, const struct cred *cred)
{
	return BPF_CORE_READ_INTO(&out->uid, cred, uid.val) ||
		BPF_CORE_READ_INTO(&out->gid, cred, gid.val) ||
		BPF_CORE_READ_INTO(&out->euid, cred, euid.val) ||
		BPF_CORE_READ_INTO(&out->egid, cred, egid.val) ||
		BPF_CORE_READ_INTO(&out->suid, cred, suid.val) ||
		BPF_CORE_READ_INTO(&out->sgid, cred, sgid.val) ||
		BPF_CORE_READ_INTO(&out->fsuid, cred, fsuid.val) ||
		BPF_CORE_READ_INTO(&out->fsgid, cred, fsgid.val) ||
		BPF_CORE_READ_INTO(&out->ambient, cred, cap_ambient.val) ||
		BPF_CORE_READ_INTO(&out->inheritable, cred, cap_inheritable.val) ||
		BPF_CORE_READ_INTO(&out->bounding, cred, cap_bset.val) ||
		BPF_CORE_READ_INTO(&out->effective, cred, cap_effective.val) ||
		BPF_CORE_READ_INTO(&out->permitted, cred, cap_permitted.val);
}

SEC("fentry/commit_creds")
int observe_credential_commit(const __u64 *ctx)
{
	__u64 scope = bpf_get_current_cgroup_id();
	if (!credential_cgroup || scope != credential_cgroup)
		return 0;
	__u32 key = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &key);
	if (!stats)
		return 0;

	const struct cred *next = (const void *)ctx[0];
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct cred *current = 0;
	struct credential_values before = {}, updated = {};
	if (BPF_CORE_READ_INTO(&current, task, real_cred) || !current || !next ||
	    read_credentials(&before, current) || read_credentials(&updated, next))
		goto unavailable;
	if (before.uid == updated.uid && before.gid == updated.gid &&
	    before.euid == updated.euid && before.egid == updated.egid &&
	    before.suid == updated.suid &&
	    before.sgid == updated.sgid &&
	    before.fsuid == updated.fsuid &&
	    before.fsgid == updated.fsgid &&
	    before.ambient == updated.ambient &&
	    before.inheritable == updated.inheritable &&
	    before.bounding == updated.bounding &&
	    before.effective == updated.effective && before.permitted == updated.permitted)
		return 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!tgid || tgid > 0x7fffffffU)
		goto unavailable;

	__sync_fetch_and_add(&stats->hits, 1);
	__u64 timestamp = bpf_ktime_get_ns();
	struct credential_record *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
	if (!record) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(record, 0, sizeof(*record));
	record->version = 2;
	record->size = sizeof(*record);
	record->monotonic_ns = timestamp;
	record->cgroup = scope;
	record->tgid = tgid;
	record->before = before;
	record->next = updated;
	const struct task_struct *leader = 0;
	__u64 start = 0;
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&start, leader, start_boottime) && start)
		record->start_boottime_ns = start;
	bpf_ringbuf_submit(record, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
unavailable:
	__sync_fetch_and_add(&stats->hits, 1);
	__sync_fetch_and_add(&stats->discarded, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
