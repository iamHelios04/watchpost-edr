// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "process_record.h"

struct super_block {
	__u32 s_dev;
} __attribute__((preserve_access_index));
struct inode {
	unsigned long i_ino;
	__u16 i_mode;
	const struct super_block *i_sb;
} __attribute__((preserve_access_index));
struct file {
	const struct inode *f_inode;
	__u32 f_flags;
} __attribute__((preserve_access_index));

struct file_open_record {
	__u64 monotonic_ns;
	__u64 ino;
	__u64 cgroup;
	__u64 start_boottime_ns;
	__u32 tgid;
	__u32 device;
	__u16 version;
	__u16 size;
	__u8 access;
	__u8 has_start;
	__u8 operation;
	__u8 reserved;
};
_Static_assert(sizeof(struct file_open_record) == 48, "file record size");
_Static_assert(__builtin_offsetof(struct file_open_record, access) == 44, "file access offset");

const volatile __u64 file_cgroup = 0;

static __always_inline int observe_file(const struct file *opened, __u8 operation)
{
	__u64 cgroup = bpf_get_current_cgroup_id();
	if (!file_cgroup || cgroup != file_cgroup)
		return 0;
	if (!opened || (unsigned long)opened >= (unsigned long)-4095)
		return 0;
	__u32 key = 0;
	struct exec_counters *stats = bpf_map_lookup_elem(&counters, &key);
	if (!stats)
		return 0;

	const struct inode *inode = 0;
	const struct super_block *sb = 0;
	__u16 mode = 0;
	unsigned long ino = 0;
	__u32 device = 0, flags = 0;

	if (BPF_CORE_READ_INTO(&inode, opened, f_inode) || !inode ||
	    BPF_CORE_READ_INTO(&mode, inode, i_mode) ||
	    BPF_CORE_READ_INTO(&flags, opened, f_flags))
		goto unavailable;
	/* Skip nonregular objects and O_PATH handles. */
	if ((mode & S_IFMT) != S_IFREG || (flags & O_PATH))
		return 0;
	if (BPF_CORE_READ_INTO(&ino, inode, i_ino) || !ino ||
	    BPF_CORE_READ_INTO(&sb, inode, i_sb) || !sb ||
	    BPF_CORE_READ_INTO(&device, sb, s_dev) || (flags & O_ACCMODE) == O_ACCMODE)
		goto unavailable;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;
	if (!tgid || tgid > 0x7fffffffU)
		goto unavailable;

	__sync_fetch_and_add(&stats->hits, 1);
	__u64 now = bpf_ktime_get_ns();
	struct file_open_record *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
	if (!record) {
		__sync_fetch_and_add(&stats->reservation_failures, 1);
		return 0;
	}
	__builtin_memset(record, 0, sizeof(*record));
	record->version = operation ? 2 : 1;
	record->size = sizeof(*record);
	record->monotonic_ns = now;
	record->cgroup = cgroup;
	record->tgid = tgid;
	record->ino = ino;
	record->device = device;
	record->operation = operation;
	record->access = operation ? operation - 1 : flags & O_ACCMODE;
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

SEC("fexit/do_filp_open")
int observe_file_open(const __u64 *ctx)
{
	return observe_file((const void *)ctx[3], 0);
}

SEC("fexit/vfs_read")
int observe_file_read(const __u64 *ctx)
{
	if ((__s64)ctx[4] <= 0)
		return 0;
	return observe_file((const void *)ctx[0], 1);
}

SEC("fexit/vfs_write")
int observe_file_write(const __u64 *ctx)
{
	if ((__s64)ctx[4] <= 0)
		return 0;
	return observe_file((const void *)ctx[0], 2);
}

char LICENSE[] SEC("license") = "GPL";
