// SPDX-License-Identifier: GPL-2.0-only
#ifndef HELIOS_PROCESS_RECORD_H
#define HELIOS_PROCESS_RECORD_H

enum {
	HAS_PARENT = 1 << 0,
	HAS_CREDS = 1 << 1,
	HAS_COMM = 1 << 2,
	HAS_FILENAME = 1 << 3,
	HAS_START = 1 << 4,
	FILENAME_TOO_LONG = 1 << 5,
	PROCESS_CREATION = 1 << 6,
	PROCESS_TERMINATION = 1 << 7,
	HAS_PARENT_START = 1 << 8,
};

struct exec_record {
	__u64 monotonic_ns;
	__u64 start_boottime_ns;
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 gid;
	__u16 version;
	__u16 size;
	__u32 flags;
	char comm[16];
	char filename[192];
	__u64 parent_start_boottime_ns;
};

_Static_assert(sizeof(struct exec_record) == 256, "exec ABI size");
_Static_assert(_Alignof(struct exec_record) == 8, "exec ABI alignment");
_Static_assert(__builtin_offsetof(struct exec_record, flags) == 36, "flags offset");
_Static_assert(__builtin_offsetof(struct exec_record, filename) == 56, "filename offset");

_Static_assert(__builtin_offsetof(struct exec_record, parent_start_boottime_ns) == 248, "parent start offset");

/* CO-RE matches these field names in the running kernel's BTF. */
struct cred;
struct task_struct {
	int pid;
	int tgid;
	const struct task_struct *real_parent;
	const struct task_struct *group_leader;
	const struct cred *real_cred;
	__u64 start_boottime;
} __attribute__((preserve_access_index));

static __always_inline void read_parent(struct exec_record *record, const struct task_struct *task)
{
	const struct task_struct *parent = 0;
	const struct task_struct *leader = 0;
	int ppid = -1;
	int leader_tgid = -1;
	__u64 start = 0;

	if (BPF_CORE_READ_INTO(&parent, task, real_parent) || !parent ||
	    BPF_CORE_READ_INTO(&ppid, parent, tgid) || ppid < 0)
		return;
	record->ppid = ppid;
	record->flags |= HAS_PARENT;
	if (!ppid || BPF_CORE_READ_INTO(&leader, parent, group_leader) || !leader ||
	    BPF_CORE_READ_INTO(&leader_tgid, leader, tgid) || leader_tgid != ppid ||
	    BPF_CORE_READ_INTO(&start, leader, start_boottime) || !start)
		return;
	record->parent_start_boottime_ns = start;
	record->flags |= HAS_PARENT_START;
}

struct exec_counters {
	__u64 hits;
	__u64 reservation_failures;
	__u64 submitted;
	__u64 discarded;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct exec_counters);
	__uint(max_entries, 1);
} counters SEC(".maps");

#endif
