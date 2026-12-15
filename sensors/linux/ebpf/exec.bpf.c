// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

/* CO-RE matches these field names in the running kernel's BTF. */
struct trace_event_raw_sched_process_exec {
	__u32 __data_loc_filename;
} __attribute__((preserve_access_index));

struct kuid_t {
	__u32 val;
};
struct kgid_t {
	__u32 val;
};
struct cred {
	struct kuid_t uid;
	struct kgid_t gid;
} __attribute__((preserve_access_index));
struct task_struct {
	int tgid;
	const struct task_struct *real_parent;
	const struct cred *real_cred;
	__u64 start_boottime;
} __attribute__((preserve_access_index));

enum {
	HAS_PARENT = 1 << 0,
	HAS_CREDS = 1 << 1,
	HAS_COMM = 1 << 2,
	HAS_FILENAME = 1 << 3,
	HAS_START = 1 << 4,
	FILENAME_TOO_LONG = 1 << 5,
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

const volatile __u32 details = 0;

static __always_inline void read_task(struct exec_record *record)
{
	const struct task_struct *task = (const void *)bpf_get_current_task();
	const struct task_struct *parent = 0;
	const struct cred *creds = 0;
	__u64 start = 0;
	int parent_tgid = -1;
	__u32 uid = 0, gid = 0;

	if (!BPF_CORE_READ_INTO(&parent, task, real_parent) && parent &&
	    !BPF_CORE_READ_INTO(&parent_tgid, parent, tgid) && parent_tgid >= 0) {
		record->ppid = parent_tgid;
		record->flags |= HAS_PARENT;
	}
	if (!BPF_CORE_READ_INTO(&creds, task, real_cred) && creds &&
	    !BPF_CORE_READ_INTO(&uid, creds, uid.val) &&
	    !BPF_CORE_READ_INTO(&gid, creds, gid.val)) {
		record->uid = uid;
		record->gid = gid;
		record->flags |= HAS_CREDS;
	}
	if (!BPF_CORE_READ_INTO(&start, task, start_boottime) && start) {
		record->start_boottime_ns = start;
		record->flags |= HAS_START;
	}
	if (!bpf_get_current_comm(record->comm, sizeof(record->comm)))
		record->flags |= HAS_COMM;
}

static __always_inline void read_filename(struct exec_record *record,
		const struct trace_event_raw_sched_process_exec *ctx)
{
	/* Tracefs preflight checks this record shape before attaching. */
	__u32 locator = ctx->__data_loc_filename;
	__u32 offset = locator & 0xffff;
	__u32 length = locator >> 16;

	if (offset != 20 || length < 2)
		return;
	if (length > sizeof(record->filename)) {
		record->flags |= FILENAME_TOO_LONG;
		return;
	}
	if (!bpf_probe_read_kernel(record->filename, length, (const char *)ctx + offset))
		record->flags |= HAS_FILENAME;
}

SEC("tracepoint/sched/sched_process_exec")
int observe_exec(const struct trace_event_raw_sched_process_exec *ctx)
{
	__u32 key = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &key);
	if (!stats)
		return 0;
	__sync_fetch_and_add(&stats->hits, 1);
	__u64 now = bpf_ktime_get_ns();
	struct exec_record *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
	if (!record) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(record, 0, sizeof(*record));
	record->version = 1;
	record->size = sizeof(*record);
	record->monotonic_ns = now;
	record->pid = bpf_get_current_pid_tgid() >> 32;
	if (details) {
		read_task(record);
		read_filename(record, ctx);
	}
	bpf_ringbuf_submit(record, 0);
	__sync_fetch_and_add(&stats->submitted, 1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
