# Roadmap

## Layer 1 in priority order

The owner authorized autonomous Layer 1 laboratory development on 2026-12-15. Each increment uses one build job and ends with a focused diff, relevant tests and an updated evidence record. [Progress](PROGRESS.md) records the current gate.

| Priority | Deliverable | Exit gate |
| --- | --- | --- |
| 0 | Review the [findings](docs/architecture/review.md), [minimum observation](docs/adr/0004-first-observation.md), [host](docs/development/environment.md), privileges, budgets and [acceptance plan](TEST_PLAN.md) | Authorized on 2026-12-15, with the [implemented exec profile](docs/adr/0006-implemented-exec-profile.md) included |
| 1a | Resolve exact Go, Clang, LLVM, header, module and generator candidates. Review provenance, security, licensing, footprint and transitive changes | Verify and record pinned provenance, exact host packages and toolchain |
| 1b | Prepare the smallest reproducible toolchain and private module. Record digests, versions and inputs | Confirm Clang BPF target, header compatibility, pinned generator, one-job build and network-free repeatability. No native load |
| 2a | Build portable types, validation, session and event identity, clock interfaces, redaction and versioned fixtures | T2–T3 including old/new reads, bad inputs and fake collector. Core tests work without a native loader |
| 2b | Specify the C layout and independent Go decoder, native lifecycle interface and injectable I/O | T1 plus simulated T4, T7 and T8 cases. Reject malformed records, mismatched artifacts and unsupported sinks without attachment |
| 3a | Build the [minimal tracepoint program](docs/architecture/linux-exec.md), ring and counters. Generate platform-constrained bindings | Inspect sections, helpers, license, layouts, target type requirements, object digest and clean regeneration. Recheck T1 without kernel loading |
| 3b | Wire the foreground Linux loader, readiness, JSON, separate health, counters and cancellation | Run all unprivileged checks, including fake attach errors, loss reconciliation, partial writes and bounded shutdown. Review exact lab artifact and authorization scope |
| 4a | Confirm target boot, metadata, namespaces, policy, artifact and least access for tests in the authorized lab | T4 live preflight, verifier acceptance, attach and verified detach |
| 4b | On the approved isolated host prove successful and negative cases, repeated exec, privacy, bounded loss, recovery and cleanup | T5–T8 pass with independent evidence. Stop if the host, data scope or resource budget changes |
| 4c | Measure three paired trials, record target misses, review security and reconcile every gate | T9 plus complete T1–T9 evidence, no open critical defect. Record M1 disposition before expanding coverage |
| 5 | Process lifecycle and attribution | Only after M1, test fork, exit, PID reuse, ancestry, gaps, namespaces and clock changes. Keep lifecycle events and identity joins separate from the opt-in exec detail profile |
| 6 | Shared agent resilience | Test service isolation, bounded queues, encrypted spool and recovery. Add authenticated configuration, enrollment and transport against a test peer in separate increments |
| 7 | Additional native coverage | Prioritize file and network semantics by measured value, privacy and cost. Give every event an independent profile, budget and tests |
| 8 | Platform delivery | Native Windows and macOS adapters, capability and packaging tests, verified updates and recovery. Enforcement requires a separate proposal and approval |

No file or network telemetry before verified M1. No fixed dependency on access to tracefs for fixture work or offline compilation. A missing runtime prerequisite leaves the native gate blocked. Rebaseline on kernel or host change. Never expand scope to hide a failed test.

## M1 implementation sequence

The following sequence consolidates priorities 0–4c. See the [host and toolchain evidence](docs/development/environment.md), [test plan](TEST_PLAN.md) and [progress](PROGRESS.md).

1. **Review and reproduce the build.** Agree scope, privacy, budgets and [L1–L6](REQUIREMENTS.md). Verify download provenance. Pin the Go toolchain, cilium/ebpf and bpf2go, Clang, LLVM and headers. Review licenses and generated artifacts. Use one job and repeat the build offline.
2. **Unit test the contract.** Build the [versioned cross-platform Go schema](docs/architecture/events.md) with a Linux exec profile and an independent [versioned native ABI decoder](docs/architecture/linux-exec.md). Use fixtures to verify input bounds, versions, field statuses, clocks and identity. Emit one validated JSON event per stdout line with bounded structured diagnostics and health on stderr.
3. **Generate and wire the audit sensor.** Use C eBPF for successful exec only. Inspect BTF and apply CO-RE where required by type access. Verify default-mode minimization and bounded optional payload reads. Use the cilium/ebpf Go loader with runtime tracepoint lookup, a shared BPF ring, per-CPU loss counters and one reader. Exercise startup errors, partial writes, cancellation, detach, bounded drain and cleanup using fakes.
4. **Run Linux integration tests in the authorized lab.** Review the exact artifact, permissions, isolated harness and stop conditions. Expect one observation per successful image replacement, including repeated exec, and none for a failed attempt or fork alone. Verify privacy, loss under pressure, recovery and graceful shutdown. Reconcile counters against independent launches and output. Fail visibly on fatal errors or unresolved totals.
5. **Measure and decide.** Complete [T1–T9](TEST_PLAN.md) including [three paired CPU and memory trials](PERFORMANCE.md). Record results, gaps, security review, limitations, compatibility, coverage, costs, progress and change history. Record the milestone disposition before expansion. Preserve L7–L12 and P1–P8 for later stages.

## Long-term dependencies

1. Linux eBPF telemetry establishes reliable observations.
2. Shared endpoint core adds bounded offline operation and safe lifecycle.
3. Native Windows and macOS testing validates portability.
4. Secure central registration, tenant isolation, authenticated administration and durable ingestion support a small lab fleet.
5. Deterministic detection and correlation establish labelled baselines.
6. Measure behavioural models and coverage-aware optimization against those baselines.
7. Add selected evidence retrieval and optional local or approved LLM analysis.
8. Introduce restricted investigation workflows and independently validated AI runtime governance.
9. Add enterprise management, OpenHomeSIEM integration, signed deployment, delegated tenant administration and staged load tests from one endpoint through larger fleets only as measured.
10. Controlled pilots, independent review and commercial validation precede distribution.

These are proposed delivery stages. The order after M1 is revisable. Detection, administration and offline operation must remain usable without an AI service. The eight [architecture layers](ARCHITECTURE.md) describe component ownership.


## Authorized Layer 1 priority sequence

Complete each increment and verify its evidence before advancing. The original process execution profile passed its lab gate. The [current handoff](HANDOFF.md) identifies sustained capture during an outage as the next reliability check. The milestone sequence after execution covers process creation and termination, process ancestry and stable cross-event identity, file, network, credential and privilege, memory, kernel, IPC, and namespace or container telemetry. Extend the common sensor interface and normalization with tested sources, followed by bounded queues, loss measurement, offline buffering, lifecycle and health, secure configuration, secure transport, Linux service management, and installation and diagnostics. Preserve audit-only semantics and independent native Windows and macOS acceptance.
