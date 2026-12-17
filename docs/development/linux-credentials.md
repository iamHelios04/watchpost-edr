# Scoped Linux credential evidence

The original schema 0.7 opt-in `-credential-cgroup` profile filters the task's exact cgroup v2 membership before reading the prior and proposed real/effective UID, GID and effective/permitted capabilities. The source is entry to `commit_creds`. It observes a transition at the commit boundary. It cannot report the result of the enclosing syscall or represent a task-group-wide credential state. Temporary overrides, supplementary groups, saved and filesystem IDs, ambient capabilities and changes outside this scope are outside the profile. IDs are kernel numeric IDs in the initial user namespace. Masks are lossless decimal strings. [Linux credential implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/cred.c)

On Ubuntu 24.04.5 amd64 and Linux 6.8.0-151-generic, the synthetic child changed GID, then UID, which dropped effective and permitted capabilities. Both observations matched independent snapshots. The unchanged call and changes outside the cgroup produced no credential records. Kernel counts reconciled two hits and submissions with zero loss or discards. Shutdown took 0.217 seconds with BPF cleanup verified. Short-test peak collector RSS was 39,600,128 bytes. The default and detailed exec, ring saturation and output-failure regressions passed. No dependency changes.

Tested agent SHA-256 `2c7a26c5f7d7d27f5902723a8c1f112f9b4d5581777a0f4465c7ffc80aa0d1b0`. Credential object SHA-256 `f32276fc59fffc3d7732396a9f7b0c5afb8f12f3b4fa711d96da4f91336a8378`.

## Extended credential profile · pending native validation

Schema 0.14 adds saved and filesystem UID/GID and ambient, inheritable and bounding capability masks under each snapshot's details object. The 176-byte private record uses ABI version 2. Capture remains restricted to the selected cgroup. Read failures discard the whole observation and count loss. The decoder checks mask relationships and accepts changes limited to the new fields. Earlier 0.7 JSON remains readable. Upgrade readers before enabling this profile since an old reader can reject a transition where only new fields change.

Two builds produced object SHA-256 985bbb0e64c2eaa82b57865808bfcd728449134e4cdafffbbe884a368d96f4a0. The Linux 6.8.0-151-generic offline relocation test applied all 29 credential relocations. The verifier, native field accuracy, loss and overhead still require the guest. The updated witness compares saved IDs with getresuid/getresgid and the remaining additions with /proc/self/status. Supplementary groups, temporary overrides and user namespace translation remain open.
