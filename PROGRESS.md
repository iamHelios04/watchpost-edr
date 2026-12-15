# Project status • 2026-12-14

**Current gate — priority 0, owner review.** The production design review is complete. The [Layer 1 plan](ROADMAP.md) and proposed decisions await approval. Documentation only. No Go module, implementation, verified events, supported platforms, benchmark or release. Git has no commits or configured remotes. The files are untracked.

## Completed

- Initially inspected the empty Git root and recorded the product architecture, initial decisions and lab baseline. Reviewed all 21 original Markdown files in the [production design review](docs/architecture/review.md). All eight logical layers and the commercial objectives remain in scope for the product. Only the Linux audit experiment is proposed for implementation.
- Rechecked the [Ubuntu environment](docs/development/environment.md) as helios, UID 1000 with zero effective capabilities. Approved inspection ran outside the failing command sandbox as the same user. Recorded the [sandbox investigation](docs/development/codex-sandbox.md) separately.
- Recorded the [owner-verified sched_process_exec format](docs/development/environment.md#owner-verified-tracepoint). The full running BTF parse independently corroborates field offsets and shows ring-buffer functions. The ID is local evidence only. Updated [field handling](docs/architecture/linux-exec.md#tracepoint-fields-and-privacy) and T4/T6 without expanding collection.
- Compared upstream Linux exec semantics, candidate cilium/ebpf behavior, Go output handling, Microsoft ETW and Apple provider requirements with the proposal. Documented [platform boundaries](docs/architecture/platforms.md), [event evolution](docs/architecture/events.md), [minimal exec design](docs/architecture/linux-exec.md) and [deployment risks](docs/adr/0005-deployment.md). No proposed ADR is accepted by this review.

## Evidence and open gates

| Result | Scope |
| --- | --- |
| Passed | Owner read the tracepoint format. Non-root OS, package, resource, kernel config, matching header and BTF file checks completed. Cached package simulations resolved locally. Documentation consistency and local link checks |
| Failed | Sandbox loopback initialization reproduced. AppArmor transitions observed, exact denial unconfirmed. No product test has run or failed |
| Blocked | Plan approval and build dependencies outstanding. UID 1000 still gets permission denied on tracefs id and format. The intended loader needs independently authorized access. No live BPF tests authorized |
| Pending | Confirm exact toolchain, source integrity, module graph, licenses and install transaction. All [T1–T9](TEST_PLAN.md), including verifier acceptance, ring allocation and delivery, attachment, loss, shutdown and CPU/RSS trials. No privileged actions by Codex, dependency changes or system changes |

Observed Ubuntu 24.04.5 x86_64 running 6.8.0-151-generic with two cores and 7.6 GiB RAM. GCC, Make, kernel headers, bpftool and runtime libraries are present. Go, Clang, LLVM executables, libbpf development headers and bpf2go were not detected. No cilium/ebpf match in the default user module cache.

## Next decision

Review [ADR 0004](docs/adr/0004-first-observation.md), the [profile and limits](docs/architecture/events.md), [test budgets](PERFORMANCE.md) and [M1 implementation sequence](ROADMAP.md#m1-implementation-sequence-for-review). On plan approval, verify and present the smallest exact dependency transaction for authorization. Keep installation and privileged verification separate. No file or network telemetry before M1 passes. Record test evidence, outstanding defects and owner decisions here.
