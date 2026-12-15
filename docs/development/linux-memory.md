# Scoped Linux memory protection evidence

The opt-in `-memory-cgroup` profile observes successful nonzero-length returns from `do_mprotect_pkey` in an existing non-root cgroup v2 scope. It emits the requested length and protection bits, host process identity and capture time. It excludes virtual addresses, memory contents, and page-level access. The request may be rounded to page boundaries or interpreted by Linux. A successful no-op can still return zero. Consequently the record describes the request and return, with no claim about how many mappings changed. [Linux mprotect source](https://github.com/torvalds/linux/blob/v6.8/mm/mprotect.c)

On Ubuntu 24.04.5 amd64 and Linux 6.8.0-151-generic, two scoped requests for read-only and no access matched independently checked calls. An unaligned failing request, a zero-length request and identical work outside the cgroup produced no records. Two hits and writes reconciled with zero loss or discards. Cleanup was verified and shutdown took 0.222 seconds. Short-test peak RSS was 37,736,448 bytes. This sample does not establish throughput or CPU overhead for memory workloads.

Tested binary SHA-256 `872f8752a8bc3b53ed9b0a9f0349b523cc45570f2338a13e1b112554134a6cf9`. Memory object SHA-256 `d1285ca7ddbf82062d458c6ddfa6b784d1b7a1ec76cc1716f4883faa4d6772a6`.
