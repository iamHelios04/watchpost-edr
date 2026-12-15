# Verification plan

**T1–T9 pending.** This is a test specification. No sensor checks have run. For each case record date, revision or source digest, artifact digest, build flags, host and kernel, access scope, expected and observed counts, durations, errors and cleanup evidence. Report passed, failed, blocked and pending separately. Retain sanitized evidence only. A skipped gate remains open.

## Before native work

Use one build job, small fixed corpora, focused Go tests, vet and a bounded race check where supported. Inspect generated inputs and repeat the build without fetching. Compare embedded object digests. Require shared package tests without a native SDK. Use fakes for clocks, reader, counters, lifecycle and sink errors. No unprivileged test may attempt a BPF load. Native work requires explicit approval of the [lab scope](SECURITY.md) and exact operations.

## M1 acceptance matrix

| ID | Exercise | Required evidence |
| --- | --- | --- |
| T1 | Native ABI and decoder | Assert [24-byte layout](docs/architecture/linux-exec.md), C alignment, offsets, endianness and independent Go fixture. Reject short, trailing, byte-swapped, wrong version, length, flag, reserved and out-of-range PID cases. Bounded malformed input never panics or drives oversized allocation |
| T2 | Schema and privacy | Round-trip required fields and statuses. Test exact limits and one beyond, conflicting statuses, duplicate decoded keys, case aliases, invalid UTF-8, controls, integer overflow, unknown enums and malformed extensions. Test 0.1 with synthetic additive 0.2 readers and records in both directions, reject incompatible 1.0. No unapproved values in either stream. Future optional-field fixtures cover UID 0 and truncation without enabling collection |
| T3 | Time and identity | Inject clock jumps, suspend-like changes, incomparable clocks, PID reuse, reordering, ID failure and replay of an already normalized record. Distinct IDs for distinct observations, stable IDs for replay, new session on restart. No fabricated UTC estimate or PID-only joins |
| T4 | Preflight and partial failure | Simulate denied metadata, unsupported ring, missing required relocation data, mismatched digest, invalid configuration, namespace mismatch, unusable sinks, verifier, counter, reader and attach errors. Require a reason, nonzero exit, no ready signal and full cleanup. Missing unused BTF alone must not fail the synthetic helper-only profile. Separately prove authorized actual load, readiness and detach |
| T5 | Controlled success and negative cases | Launch 10 direct /usr/bin/true and 10 /usr/bin/false sequentially after ready. Exactly 20 matches with correct TGIDs, one per confirmed exec, distinct event IDs, no loss. Independently confirm exit outcomes. Ten failed execs of a missing path and ten fork-only children produce zero attributable exec observations |
| T6 | Semantics and minimization | Have a single-threaded fork child replace its image twice. Require exactly two ordered observations with same TGID and distinct IDs. Confirm one replacement per simple shebang script, relative invocation and long synthetic name. Use synthetic markers for name, arguments and environment. No marker in either stream or forbidden native field. Check required statuses and no parent inference. Any later filename mode needs a separate live test |
| T7 | Bounded loss and recovery | In an authorized test-only session on this host, pause reading a 4096-byte ring for at most 20 seconds. Cap at 136 sequential successes with at most 10 per second, then resume and prove a fresh success. Require positive reservation failures, responsiveness and final reconciliation. If saturation is unproven, record the gap and review before repeating. Inject invalid records, processing errors and sink drops separately |
| T8 | Cancellation and output failure | Test SIGINT and SIGTERM idle, active and with full pipes. Exercise short writes, broken stdout and stderr, counter and detach errors, drain expiry, concurrent close and three start/stop cycles. Test fatal cases with fakes before any live run. Apply the exit rules below |
| T9 | Measured cost | Complete the [three paired trials](PERFORMANCE.md). Compare output with independent launches. Record CPU, memory, kernel costs where observable, throughput, latency, loss, dispersion, thermal limits and target misses |

## Metadata checks for T4 and T6

- **T4 offline.** Supply synthetic tracefs views with changing IDs across boots and shifted unused offsets. Expect fresh name resolution and no dependency on unused fields. Reject conflicting name or ID, malformed metadata and stale cached results. Distinguish access denial from an absent hook. Prove that required CO-RE type failures block attachment. Keep these fixtures independent of the host and any BPF calls.
- **T4 authorized.** Under the intended loader identity, compare live `id` and `format` against each other and record the [preflight outcome](COMPATIBILITY.md). The owner's successful metadata read and offline BTF inspection cannot pass T4.
- **T6.** Inspect the generated program and ABI for absence of tracepoint payload reads. Require `process.ppid` status `unsupported` and `process.exec_filename` status `redacted` even when the source advertises both `pid` and `old_pid`. Check both output streams.
- **Deferred filename work only.** Before enabling a new profile, test the [dynamic locator](docs/architecture/linux-exec.md#tracepoint-fields-and-privacy) with varying offsets, wrong kinds, zero and excessive lengths, missing bounds, overruns, failed reads, missing NUL, invalid encoding and truncation. Require safe omission and explicit accounting. Do not add a filename reader to M1.

## Reliable evidence

Use an independent, already running harness in the verified host PID and time domains. Record child PID, operation window, known exec result and exit outcome separately. Distinguish successful exec from fork and application exit using a controlled child-to-parent success or failure protocol. Exclude background and harness launches from workload assertions only. Use sequential barriers or explicit stage signals for repeated execs. Any ambiguous match, PID reuse within an attribution window or missed harness action invalidates that trial. Require complete parseable lines and no unexplained event, duplicate, invalid record or loss in positive controls.

Agree resource limits and stop conditions before each run. Proposed ceilings are 1 MiB per output pipe and 120 seconds per individual trial including cleanup. The harness consumes both pipes and counts bytes without retaining raw records. Exceeding a ceiling ends that trial and requires review. The deliberate blockage test still has an independent timer and supervisor. Do not use a shell command per sample.

## Terminal accounting and exit status

After successful detach, complete drain and a valid final snapshot across all possible CPUs, require all three equalities over the entire session, including unrelated events.

- Accounted hook hits = reservation failures + native discards + submissions.
- Submissions = records read.
- Records read = invalid records + processing failures + sink drops + write failures + complete writes.

Use exactly one terminal category per record. Identity, normalization and encoding failures after native validation are processing failures. One partial line ending in error counts as one write failure. Separate optional field failures and diagnostic failures. A complete local write provides no evidence of durable receipt. Compare complete writes with independently parsed lines during clean runs. During collection allow in-flight differences. Missing snapshots, wrap, residual differences, crash or an interrupted drain leave unresolved totals. Never infer zero loss from unavailable evidence.

An orderly stop returns success within five seconds from signal with complete reconciliation, no residual link, owned descriptor or worker. Counted loss degrades health even if accounting reconciles. Only T7 permits intentional reservation loss in a clean trial. Injected T8 failures must produce the specified error result and identify any unresolved loss. A fatal stage, output timeout, failed cleanup or incomplete accounting requires a nonzero exit within the same shutdown budget, a bounded diagnostic if possible and independent verification of cleanup. A forced kill fails the lifecycle gate. Record any inability to verify cleanup as an open issue.

## Later gates

- Test kernel changes, native OS providers, process trees, files, network, credentials and containers only as implemented. Validate event meaning and unsupported paths independently per OS.
- Inject disk pressure, spool corruption, restarts, offline periods, certificate failures, slow acknowledgments, replay, duplicate and cross-tenant events. Test retention, recovery and bounded resource use.
- Before release require long-duration, update interruption, rollback, backup, restore, installation and removal tests, signed artifact verification, dependency and secret scans, independent security review, support documentation, privacy review and a recovery exercise. No unreviewed critical issues.
