# Linux scoped regular-file open evidence • 2026-12-15

The optional `-file-cgroup` scope is an existing non-root path relative to the cgroup v2 mount. The loader resolves it beneath that mount, checks the filesystem, retains a descriptor and configures its kernel cgroup ID in the BPF object. The hook filters the current task's exact cgroup before reading file metadata. Child cgroups have distinct scoped identities.

The source is the successful return from Linux `do_filp_open` on the verified kernel. It observes a regular-file object open in this helper. Later file-descriptor installation, reads, writes, renames, deletes, other open paths and asynchronous origin attribution are separate questions. The record contains host TGID, optional process lifetime key, captured time, access mode, filesystem device and inode. Kernel error returns, nonregular objects and O_PATH handles are excluded. No file path or contents enter the record. The 0.5 JSON profile names the cgroup scope and the observed helper. A device/inode pair can be reused and is not a global or permanent identity. [Linux namei implementation](https://github.com/torvalds/linux/blob/v6.8/fs/namei.c)

## Native results

Ubuntu 24.04.5 amd64, kernel 6.8.0-151-generic. Verified binary SHA-256 `153df56b39d1b450088ddb95ba22f496130c84133d07862ea7fb12dcbdccaaab`, file object `45e0e9652b70c1bc089b6ce68f6086b4f491252c1b03d24a2ad5910455da00c5`. The only process moved to the newly created cgroup was the synthetic test child. The harness removed it after exit. The agent used the established temporary loader capabilities.

Three matching file events reflected independently known read, write and read/write access, PID, cgroup and device/inode. The failed open, O_PATH handle, directory open and matching open outside the cgroup produced no file event. A successful exec outside the file scope still arrived on the same ring. The terminal totals reconciled four hits and writes with zero losses or discards. Shutdown took 0.330s and the harness verified kernel resource cleanup. Peak collector RSS in this short run was 40,210,432 bytes. It is a functional smoke measurement. No file workload throughput claim follows.

The same artifact passed process ancestry, lifecycle, exec, shared-ring saturation, forced output failure and injected native startup/counter failure regressions. General file activity, other kernel versions and broader workload cost remain open. The scope is intentionally a lab profile.
