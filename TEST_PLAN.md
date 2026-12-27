# Verification plan

For encrypted activity history exercise exact replay, conflict rejection, wrong key and scope, tamper, unsafe permissions, low space, record limit, pagination under concurrent arrivals and read-only reopening. Confirm console access denial and verify that the History only screen has no live tabs or invented health. With a private guest feed compare retained counts and page boundaries against admitted rows. Exercise signed guest delivery and storage separately per the [guest acceptance procedure](docs/development/linux-virtualbox-acceptance.md).

For live activity run `python3 -B tests/integration/live_view.py` and `python3 -B tests/integration/layer8_console.py --browser`. Check the private socket lifecycle, failed readiness, scoped role denial, mismatched totals, event retention, escaping and process correlation. In the approved guest, verify the workload inode, loopback peer, executable, parent and time interval independently. Repeat across a session boundary and confirm cleanup.

Layer 6 requires positive rule and model case exports, unchanged source ciphertext, evidence digest and link checks, audit write protection, PID reuse isolation, ancestry ambiguity and incomplete coverage controls. [Investigation walkthrough](docs/development/layer6-investigation.md#reproduce-the-walkthrough)

Layer 4 requires verified snapshot separation, reproducible findings, poisoning and drift controls, abstention and a labeled holdout comparison. [Behavior evaluation](docs/development/layer4-behavior.md)

Layer 3 checks and invocation are documented in the [offline detection evaluation](docs/development/layer3-detection.md#reproduce-the-lab-evaluation).


[The current evidence record](docs/development/linux-exec-m1.md) identifies the artifact, host, scope, actual counts and open checks. Each case records expected and observed outcomes, error classes, duration and cleanup evidence. Retain sanitized summaries.

## M1 acceptance matrix

| ID | Exercise | Required evidence |
| --- | --- | --- |
| T1 | Native ABI and decoder | Assert the 248-byte v1 and 256-byte v2 layouts, C alignment, offsets, endianness, counter layout and independently built Go record. Exercise malformed length, version, flags, reserved bytes and PID. Bound decoder fuzzing. Inspect ELF and repeat generation offline |
| T2 | Schema and privacy | Round-trip envelope, UTC receipt, optional status and zero credentials. Reject malformed UTF-8 or escapes, duplicate decoded keys, case aliases, invalid enums, conflicting statuses, oversized inputs and invalid extension versions. Read 0.1, 0.2 and bounded additive 0.x fixtures. Keep synthetic argument and environment markers out of both streams |
| T3 | Time and identity | Test backward receipt clock, UUID entropy failure, unique events, replay, restart and process reuse. Match CLOCK_MONOTONIC to independent launch windows. Verify string precision. Check repeated exec process identity including a thread takeover |
| T4 | Preflight and partial failure | Test denied permissions and missing prerequisites, incompatible required metadata, mismatched ID or artifact, invalid config or sinks and verifier or reader failure. Verify startup cannot report running on failure. Confirm actual verified load, tracepoint link, two-CPU observations, detach and absence of the kernel object IDs after cleanup |
| T5 | Controlled success and negative cases | Launch 10 direct true and 10 false, and independently witness successful exec and exit. Generate ten missing-path errors and ten fork-only children. Require exact matching TGIDs with no losses or duplicates and no matching events for the negative controls |
| T6 | Semantics and minimization | Assert repeated single-threaded and non-leader exec, shebang and relative filenames, bounded long-path omission and synthetic-marker privacy. Compare real UID/GID, event-time parent, task comm and tracepoint filename. Confirm default mode emits field statuses without details. Verify fresh metadata and scope |
| T7 | Bounded loss and recovery | Stop collector reading for no more than 20 seconds with a 4 KiB ring. Produce at most 136 launches at no more than ten per second. Resume, prove a new success and reconcile positive reservation loss. Exercise invalid record, processing and output categories using fixtures or fault injection |
| T8 | Cancellation and output failure | Test SIGINT and SIGTERM, idle, active and with full pipes. Exercise broken stdout and stderr, short writes, drain expiry, counter and detach errors, close and multiple restart cycles. Check terminal state and kernel release in each native case |
| T9 | Measured cost | Complete three alternating paired trials using the [measurement procedure](PERFORMANCE.md). Record overhead, memory, output, latency, loss, thermal observations and target misses |

## Reliable evidence and bounds

Use one build job and a small fixed corpus. No unprivileged unit test loads BPF. Run the native harness in the authorized lab after reviewing the exact artifact. The harness uses the verified host clock and PID domain, a close-on-exec witness and an independent child exit status. Keep ambient observations in full-session accounting. Exclude them only from workload matching. Ambiguous attribution, duplicates, a missed launch or an unknown total invalidates a controlled trial.

The native harness keeps a 1 MiB limit per pipe, bounded wait times and sanitized output. Recheck policy, privileges and thermal conditions for new hosts. Use the [field-handling rules](docs/architecture/linux-exec.md) for live and malformed filename checks. Declared readiness proves that the reader exists and the link has been attached. It does not attest kernel-wide completeness before the BPF program runs.

## Terminal accounting and exit status

After detach, bounded drain and a final snapshot across all possible CPUs, the following equalities must hold.

- Hook hits equal reservation failures plus native discards plus submissions. The exec profile has no discard path. Lifecycle counts a failed required process identity read as a native discard.
- Submissions equal records read.
- Records read equal invalid records plus normalization or encoding failures plus write failures plus complete writes. There is no drop-on-full user-space queue.

Exactly one terminal category applies to each read record. Optional read failures and over-limit names have separate counts. Partial or unsuccessful writes count as output failures. Missing snapshots, incomplete drain, an interrupted process or discrepancies leave unresolved totals. Compare complete writes with independently parsed lines.

A clean stop must reconcile and finish within five seconds of a lab signal. Counted loss produces degraded health. A fatal input, output, accounting or cleanup error produces a nonzero exit and bounded diagnostics when the health pipe is available. A forced kill fails the lifecycle gate.

## Process lifecycle increment

Exercise fork without exec, failed exec, successful exec, ordinary threaded exit and leader-first exit. Independently confirm parent, PID, worker TID and process key. Require no thread-only observations and exactly one terminal observation per controlled group. Verify shared-ring pressure, recovery, bounded resources and previously accepted exec tests. Record exact BTF sources and limitations.

## Ancestry increment

Verify process and parent keys across controlled reparenting and synthetic PID reuse. Check distinct IDs for reused parent PIDs with different start times and reject parent keys without a verified parent PID. Rerun exec and lifecycle regressions.

## Scoped file increment

Independently verify read, write and read/write regular-file opens, inode and filesystem device, PID and scope. Require no matching events from outside the cgroup, failed opens, directories or O_PATH handles. Verify versioned decoding, missing and out-of-scope inputs, shared delivery, resource sampling and teardown.

## Scoped network increment

Verify successful IPv4 and IPv6 stream connects, numeric address, port, source, process and cgroup using loopback inside a temporary namespace. Use refused, datagram and out-of-scope connections as negative controls. Verify decoding, reserved bytes, shared totals, cleanup and startup failures.

## Scoped credentials

Compare both commit snapshots with a synthetic child's independently read UID, GID and capability state. Verify unchanged and out-of-scope controls, malformed records, loss and teardown.

## Scoped memory protection

Exercise read-only and no-access requests on a synthetic anonymous page. Verify lengths, flags, cgroup, failed and zero-length controls, loss and cleanup.

## IPC, namespace and module activity

Verify scoped socketpair types and resulting UTS namespace inode against a disposable child, with failure and out-of-scope controls. Verify module phase ABI and attachment independently. Actual module loads and unloads require explicit approval in a disposable Ubuntu VM.

## Portable delivery

Check FIFO ordering, capacity and loss categories. Exercise failed writes, idle flushing, periodic snapshots and durable accounting separately.

## Offline spool

Verify private file ownership, encryption and authentication, bounded records and bytes, restart and partial-write recovery, exact duplicate and conflicting identity handling, replay expiry and explicit acknowledgments. Hard power interruption and disk-full testing need a disposable filesystem.

## Local trust and staging

Verify endpoint-bound signed startup, rejected signatures, expiry and sequence floor. Verify loopback mutual TLS and that an unmatched acknowledgment leaves encrypted spool data pending. Verify staged digests, diagnostic permission reporting and offline service syntax.

## Later gates

- Verify additional kernel versions, native provider compatibility and new process, file, network, credential, memory, kernel, IPC and container telemetry only as implemented. Test source semantics and failure modes independently.
- Exercise bounded queue and spool pressure, corruption, restarts, interrupted updates, offline trust, secure configuration, replay, tenant boundaries and recovery at their respective stages.
- Before release require long-duration and packaging tests, signed artifacts, dependency and secret scans, independent security review, privacy and license review and a recovery exercise.

## Current acceptance regressions

- Managed loopback trust. Exercise valid mutual TLS, exact peer URI, CRL floor, stale CRL, revocation, renewed leaf and expired leaf. Check verified acknowledgment and retention after failed sends. Durable trust distribution and endpoint-side revocation have separate gates.
- Signed lab releases. Exercise valid install and upgrade, artifact tamper, sequence downgrade, signed rollback, rollback replay, incomplete stage and expiry. Use a private disposable root and ephemeral offline fixture keys. Add distinct-binary upgrade, interruption, disk exhaustion and recovery before release.
- Bounded service exercise. Start the digest-verified signed agent in a transient systemd job without boot installation. Validate heartbeat/session, terminal accounting, time limits, limited retry without BPF capabilities and BPF object cleanup. Before persistent operation, independently test missed heartbeat, restart under service-level fault, cancellation, operator repair and privilege separation.
- Offline replay regression. Delay the first acknowledgment until the next record ages out. Acknowledge only the first record and confirm the second is retained for controlled expiry.

Additional acceptance regressions exercise group exit code zero and fatal signal against an independent wait result, opt-in scalar file I/O and open-only compatibility, per-thread runtime capability clearing, distinct native signed release updates, client CSR enrollment and rotation, process-crash recovery and real ENOSPC in a private tiny tmpfs. Record hook availability, before-and-after BPF IDs, checksum-verified binaries and the current kernel with the results.

A stale-health fixture starts a supervised child that declares readiness once and becomes silent. Require a timeout, a non-reconciled result and process cleanup. A separate transient systemd regression exercises one restart after a subprocess crash and independently checks BPF object cleanup.

Use the private mixed-workload fixture for paired baseline and collection phases. Require each controlled PID to account for process creation, exec, exit, regular-file open/read/write, loopback connect, socketpair and anonymous pipe. Exercise an unsuccessful pipe user copy in the same scope. Reconcile total ring and output counters and preserve observed tail latency. The fixture stops at its thermal, memory and byte bounds. Record repeat representative work separately from the synthetic NUC run.

Test the boot observation template inside a disposable Ubuntu guest with signed staged artifacts and the dedicated account. Verify non-root startup identity, all thread capability sets, counts, restart limits, service state after a guest reboot and clean BPF cleanup. For power interruption use a separate attached ext4 test image with a checkpoint observer outside the guest. Interrupt before and after the file sync, rename and directory sync boundaries. Reboot and check durable acknowledged records, stale staging and replay integrity. Keep the module lifecycle test on its separately authorized disposable VM.

### Installed durable exec service

Stage the signed collector and the durable systemd template on the disposable guest. Use a private root-owned spool key source and verify the service account and all runtime capability sets. Witness a single invocation longer than the bounded observation window, inject a main-process crash, and require a manager restart with a distinct invocation. After a clean stop, authenticate and deduplicate all records with the provisioned key and assert preservation of the IDs witnessed before the crash. Save the receipt, reboot the guest and verify automatic startup before authenticating previous-boot and new records together. Fill the spool to its record bound with synthetic IDs, trigger one successful append followed by failed writes, and verify retained records, unknown tails and the manager start limit. For storage power interruption use the separate checkpoint fixture and the externally driven VirtualBox procedure. [Guest procedure](docs/development/linux-virtualbox-acceptance.md)

### Concurrent delivery and offline duration

Validate an actual mutually authenticated loopback receiver that durably commits an event before acknowledgment. Force an outage and a receiver exit after commit. Confirm same-ID retry, durable deduplication, rejection of a changed payload under an existing ID, concurrent collection while replay is active, pressure bounds, and final reconciliation. For the two-hour profile, verify all 36,000 controlled execs plus new launches during recovery, record allocated storage, and verify the pre-reconnect IDs at the receiver. [Native fixture](tests/integration/linux_guest_delivery.py)


For the disposable guest's opt-in timing profile, pause only the verified test unit's supervisor and collector for 12 seconds. The same invocation must continue after a fresh kernel-counter heartbeat. Then stop only the collector while its supervisor remains scheduled. Require a missing-heartbeat failure, an explicit unknown tail and a new invocation after systemd restarts the unit. Exercise the fixture with an old install manifest left beside the artifacts. New runs must use independent private state. The two-hour test still requires the original invocation and the exact controlled-event delivery checks.

Run `python3 -B -m unittest discover -s tests/integration -p test_guest_delivery_timing.py` without privileges. A 39-second synthetic gap must trigger a service check before another launch and avoid an immediate burst. The separate 250 ms sampler must report the gap. Follow with the one-hour guest diagnostic and retain the original two-hour acceptance gate.

Check the optional guest `--limited-cpu` profile against the same continuity, watchdog, duplicate and 10-second live catch-up gates. Verify the observed CPU mask. Report any additional recovery interval separately as a failed test.

Use HELIOS_TEST_BTF=/sys/kernel/btf/vmlinux go test -count=1 -run TestOfflineCORE -v ./sensors/linux/loader for offline CO-RE checks. Run linux_credentials.py on the authorized guest for schema 0.14 and compare both snapshots. Recheck the managed service with a dedicated endpoint CA and successive CRLs. The unprivileged TestPersistentConfigFloor and TestEndpointIdentityEnrollmentAndRotation tests cover local configuration and revocation.

Run HELIOS_LOCAL_MIXED=1 go test -count=1 -run TestMixedDurability -v ./internal/supervisor for 1,500 synthetic records and encrypted replay. Use the separate guest mixed test before interpreting this as live sensor coverage.

On the isolated Ubuntu guest, run `sudo python3 -B tests/integration/linux_syscalls.py "$PWD/build/helios-agent"` with a verified binary and fixture. Require scoped rename, unlink, failed unlink (ENOENT), mmap, munmap, bind and listen, no control PID or path disclosure, clean shutdown and group removal. Inspect link cleanup and measure idle overhead separately. This fixture does not exercise privileged module operations or cover every hook.

### Independent service health

Run `build/helios-labrelease check-service ENDPOINT_UUID` as an unprivileged account. The VM-only linux_guest_delivery.py watchdog regression requires down after stop and running before the pause and after the stalled collector restarts. Separately enable the matching helios-health@UUID.timer in the isolated guest and verify journal output at 15-second intervals after a 30-second initial delay, including across a guest reboot. Disable the timer during removal. Confirm the checker has no access to spool credentials. No endpoint state is changed by check-service.

Run `go test -race ./internal/labconfig ./cmd/agent` and `python3 -B tests/integration/linux_authority.py build/helios-agent` as an ordinary user. Require denial of stale and conflicting authorization, wrong signer, suspended trust, invalid time and command-line overrides. The offline CLI fixture creates temporary Ed25519 keys and never requests valid capture. Positive delegated attachment and interruption during actual filesystem synchronization are guest gates.

### M2 · additional lifecycle controls

The unprivileged C fixture compiled with warnings as errors. clone3, CLONE_VFORK and shared file table and filesystem context children each agreed with the independently waited PID, parent and exit code 19. Controlled exits 127 and 255 and SIGALRM and SIGUSR2 matched wait results. Guest linux_lifecycle.py --extended-only must still compare these results with captured identities, ordering, duplicates, loss and exit status. No new sensor acceptance credit.

Run the isolated guest mixed delivery fixture on the new exec object. Require one entity per controlled child across all operations, distinct child identities, parent PID matching the launcher and one parent entity across creation and execution. Reject names, paths or credentials in these process records. Repeat the original exec checks on the changed object before accepting it.

### Local mixed TLS delivery

Run `go test -race -count=1 ./internal/delivery` for the short fixture. For the minute exercise build `go test -c -o build/delivery.test ./internal/delivery` and run `GOMAXPROCS=1 HELIOS_MIXED_MINUTE=1 /usr/bin/time -v build/delivery.test -test.timeout=100s -test.v -test.run '^TestMixedLoopbackRecovery$'`. Require the initial third to remain queued through HTTP 503, a retry after lost receipt and after an incorrect digest, exact byte equality for every unique ID on disk, matching verified and retired counts, and zero pending. The test receiver is temporary, loopback only, and accepts synthetic data.

### Deferred post-ack history checks

Build and review the new path before enabling it. Verify default-off behavior, minimal field restrictions, separate credentials, duplicate retry after archive sync, original age across outage, eviction and expiry, lock exclusion, corruption, clock reversal, disk exhaustion and source preservation. Exercise parent changes, same-PID reuse, ambiguous timestamps, missing edges, expired anchors, cycles and cross-session exclusion. Measure additional write latency and verify native mixed replay on the guest. No results recorded for this increment.

## 2026-12-22 • Linux development build

Deferred by owner. Exercise all 25 hooks with independent outcomes, out-of-scope controls, invalid ABI, partial attach cleanup and saturation. Cover per-PID ordering, loss receipts, history expiry, interrupted rekey, expired and conflicting catalogues, active configuration revocation, CA overlap and removal, stale CRLs, concurrent renewal, offline restart, package upgrade, service status and network restrictions. Repeat outage, duplicate, disk-full, crash and sustained mixed-load gates on the guest. Use the existing [VirtualBox procedure](docs/development/linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) for host intervention.

### 2026-12-22 • Service follow-up

Deferred exercises include ten additional tracing hooks and all extended result cookies, truncated group lists, spoofed workload labels, parent gaps, collector filter failures and teardown, policy withdrawal under load, issuer replacement, substituted spool bytes, ENOSPC before and after rename, scheduled prune contention, key recovery and isolated package transitions. No test was executed for this change.

## 2026-12-23 • Native validation

The kernel preflight for the guest delivery fixture requires --expected-kernel. Offline backlog comparisons exclude .pending files and independently require durable receiver IDs. Terminal retirement checks reconcile authenticated pending records separately. The intentional outage reports degraded delivery with normal capture. See the [run evidence](docs/development/linux-acceptance-2026-12-23.md).

### Deferred schema 0.19 and durable replay regressions

When testing resumes, run the loader, event schema, supervisor, spool and delivery suites. On the authorized Ubuntu guest compare successful, refused, closed and out-of-scope IPv4/IPv6 active opens with an independent client. Verify cookie reuse across each establishment, opener attribution when the state changes asynchronously, exclusion of passive accepts, rejected malformed state values and loss at both map and ring capacity. Require native teardown and artifact identity.

Compare optional namespace inodes to an isolated workload's procfs namespace symlinks after controlled switches. Exercise time and PID for-children changes independently, preservation of older schema records, unknown optional fields, and exact durable replay with signed workload enrichment. Enable each new durable profile independently and then together. Require readiness to name exactly the enabled sources and scope isolation to hold. Any module stimulus belongs on the authorized disposable guest.

Inject a directory-sync failure after publish and after retirement. Require replay to fail while the sync error persists. Restore the filesystem and verify authenticated IDs, unchanged bytes, durable acknowledgments and no local record retirement on unconfirmed delivery. Verify reconnect attempts remain bounded and cancellation interrupts the retry wait. Follow the existing [isolated sudden power-loss procedure](docs/development/linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) when authorized.

**Layer 7 offline task review.** Run `python3 -B tests/integration/layer7_tasks.py` after `make verify build-receiver`. Check signature and snapshot binding, attribution abstention, file and peer scope, exact event digests, unchanged evidence and export receipts. Native runtime attribution and deployment remain separate acceptance tests.

Run the authorized [native worker test](docs/development/layer7-governance.md#linux-reproduction) to verify approval rejection, independent key revocation, lifecycle completeness and real file scope verdicts. Test key overlap and expiry with go test ./internal/governance.

**Layer 7 live checks.** Run make verify build-receiver and targeted Go race checks. Run tests/integration/layer7_tasks.py, layer7_journal.py, layer7_relay.py and layer7_codex.py with the absolute local CLI path for the last fixture. Run the authorized layer7_native.py reproduction and layer7_benchmark.py for the bounded journal measurement. [Acceptance matrix](docs/development/layer7-live.md#acceptance-evidence-and-boundaries)

Run make test-console and the optional [Layer 8 Chromium fixture](docs/development/layer8-console.md#verification). Confirm cross-tenant denial, stale revision rejection, scope and certificate checks, dashboard navigation, evidence inspection, role separation, logout, heartbeat freshness and backup reopen.

Run `make test-console-services` with the Ubuntu Python dependencies documented in [Layer 8 operations](docs/development/layer8-operations.md). It includes the base console suite. Check SSO replay and claim rejection, certificate rotation, time-limited support, signature and rollback rejection, Go consumption of staged trust, four synthetic process and network signals with exactly one high-priority alert, HEC pending acknowledgment after restart, archive tamper detection, holds and tenant-only backup reopen. Exercise a full tenant and kill only the disposable test leader. Confirm takeover, old session denial, successful duplicate retry and database integrity. Run both optional Chromium exercises separately. Live provider conformance, a sustained multi-tenant soak and host failure remain separate tests.

Run `make verify test-console-operations` under the lab development user with a single build job. Confirm distinct binary builds, altered artifact rejection, retained active state, lost-reply verification, canary gating, stale controls, timeout, cancellation, isolation, signed rollback and endpoint retirement. Expect one diagnostic from the deliberately corrupted installation. Test HTTPS key replacement, insufficient sign-in assurance, destination mismatch and encrypted recovery refusal on corruption, wrong key, wrong tenant, old generation and nonempty destination. Run `systemd-analyze verify packaging/console/*`. The [fleet runbook](docs/development/layer8-fleet.md) lists the optional browser and longer load exercises.

For the Layer 8 overview, check that resolving an alert reduces the active counts while the historical flagged count stays the same. Verify all collector sample states and the 90-second freshness boundary. In the Chromium console fixture, select each of the 6, 12 and 24 hour windows. Check the selected control, exact totals, UTC tooltip, hourly row count and endpoint card navigation. At 390 pixels verify that the page and activity list fit without horizontal scrolling.
