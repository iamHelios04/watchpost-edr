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
};

_Static_assert(sizeof(struct exec_record) == 248, "exec ABI size");
_Static_assert(_Alignof(struct exec_record) == 8, "exec ABI alignment");
_Static_assert(__builtin_offsetof(struct exec_record, flags) == 36, "flags offset");
_Static_assert(__builtin_offsetof(struct exec_record, filename) == 56, "filename offset");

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
