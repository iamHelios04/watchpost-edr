# Project status • 2026-12-27

## 2026-12-27 • Development handoff

[Where to resume, current lab use and enterprise release criteria](HANDOFF.md) records the private GitHub code checkpoint `cd01632`, the 21-second guest stall and remaining work across all eight layers. A read-only check at 16:44:56 UTC showed 1,413 retained events, nine sessions reconciled and the tenth receiving. This was an interim count. Final reconciliation and sustained continuity remain open. No change to the Linux acceptance score.

## 2026-12-27 • Recovery checks and retained activity

The [guest audit](docs/development/linux-layer1-completion-audit.md) records signed lab service replay, controlled restart, three spool crash boundaries and two disk-full passes. An independent diagnostic failed during a 21 s guest CPU soft lockup. Removed the verified guest test staging files. Correlate VirtualBox host logs with 16:24:22 UTC before another sustained run. Keep the original continuity and power-loss gates open.

Added optional bounded [encrypted live history](docs/development/linux-live-view.md#encrypted-history) and read-only console review. The interrupted memory-only feed could not be recovered. A new private run at 16:25:42 UTC retained 1,289 observations by 16:30:51 with two sessions reconciled and a third in progress. Chromium checked the guest feed, seven matched examples, detail selection and older/newer pages. At 16:33:10 UTC an independent read-only reopen authenticated and validated all 1,311 distinct event IDs and bodies across 14 pages (394 exits, 382 creations, 377 executions, 83 opens, 72 reads, two writes and one connection). Ten focused tests including abrupt writer exit, Ruff and the console integration suite with Chromium passed, including tenant and role checks and reopening saved activity. The feed remains a scoped diagnostic with inter-session gaps.

## 2026-12-27 • Detailed private Linux activity

The original minimal viewer completed 30 bounded sessions with 981 process executions. On the authorized Ubuntu 24.04.5 VirtualBox guest running 6.8.0-155-generic, the first detailed launch was rejected at configuration because the queue exceeded its 64-entry bound. Correcting the queue preserved the limit. The next short run reconciled 192 rows with a nonblocking connection result. A blocking loopback test reconciled 188 rows, comprising 10 process creations, 8 executions, 12 exits, 83 opens, 72 reads, 2 writes and one successful TCP connect. The controlled checks matched three executable names, UID/GID, parent lifetime identities, timing, file inode and loopback peer. The final reusable supervisor includes subsequent readiness and shutdown fixes.

The VM reconnected at 16:16 UTC. SSH host verification, non-interactive sudo, VirtualBox identity and agent digest checks passed. A Chromium check through the private Unix socket rendered the execution, file and network detail panels with seven verified workload examples. A first-session snapshot showed 381 events and zero reported failures, including 70 executions, 76 creations, 77 exits, 157 scoped file operations and one controlled loopback TCP connection. Reliability testing remains open. Mac access and final shutdown reconciliation remain unverified.

Added the [private activity view](docs/development/linux-live-view.md) with session-bound ancestry, scoped file and socket details, explicit gaps, search and separate verified test observations. Eight focused tests passed, including the viewer process, mutual TLS health receipts, private socket cleanup, redaction and bounded storage. Chromium checked authenticated navigation, mobile layout, escaping, search and evidence. Other tenants, support, viewers and relays were denied. The console, identity, release, rollback and recovery fixtures passed. These checks do not close full pipeline, durability, power-loss or production acceptance gates.

## 2026-12-27 • Temporary Linux VM process view

Verified the Ubuntu 24.04.5 VirtualBox guest on kernel 6.8.0-155-generic over pinned SSH. The minimal agent built from 2743a68 matched the guest SHA-256, eeb859792c2fd015dcf7f55816513c8b11749ab2c53415ecc7f8d49666f620af. The guest refused execution on its noexec runtime mount. Kept that protection and used a temporary root-owned executable under the local library directory. A transient non-root service cleared loader capabilities before readiness. Its eight-second probe matched the witness PID, reconciled five execs and exited inactive.

A separate lab viewer keeps the latest 100 minimized process observations in memory behind a private SSH-forwarded Unix socket. Collector health uses the loopback console's scoped mutual TLS relay with verified receipts. The event rows use the SSH stream directly. Chromium rendered the rows and refreshed using the socket. Unexpected hosts and cross-site requests returned 403. The LAN sample site is unchanged. Mac access was not verified. The short gaps between 120-second sessions and volatile display mean this exercise does not establish continuous durable delivery or change acceptance scores. The temporary viewer and keys are excluded from Git.

## 2026-12-27 • Watchpost console and browser access

Redesigned sign-in, navigation, activity, and collector health. The chart, hover details and accessible table use the same 6, 12 or 24 UTC hour buckets. The first phone layout check exposed overflow from the activity header. The corrected layout passed the 390-pixel document and table checks. The read-only sample preview also passed Chromium checks at 320, 390, 840, 1120 and 1440 pixels. Its fixed sample contained 5, 10 and 12 records in those three windows, including 3, 4 and 4 flagged records respectively.

The Layer 8 console, services and fleet browser suites passed, including SSO, temporary support revocation and the intentional corrupt release rejection. A separate local check used the encrypted preview identity with server certificate validation to sign in as an analyst, read the dashboard and sign out. The TLS listener refused a missing client certificate. The synthetic preview returned 404 for the identity and password filenames. Native Mac Keychain import and Safari access from a second device remain unverified. No authentication policy change or release claim.

## 2026-12-27 • Layer 8 dashboard detail and accuracy

The overview now reads a single tenant-scoped SQLite snapshot. It shows active and high-priority alerts, exact UTC hour counts for retained console records and the latest collector sample states. Evidence dialogs display record identity, receipt time and the content digest. Collector counters describe the reported session. The dashboard fixture checks the 90-second freshness boundary, future timestamps, reported failures, missing samples, retired endpoints, exact alert counts and responsive layout. The console operations suite and Chromium fixture passed. [Console guide](docs/development/layer8-console.md)

## 2026-12-27 • Layer 8 controlled Linux releases and recovery

The [fleet workflow](docs/development/layer8-fleet.md) now coordinates canary installation, signed upgrades and signed rollback using pre-positioned Linux artifacts. Administrators can see wave status and pause, resume or cancel. Endpoint retirement closes console relay access while preserving history. Added per-tenant relay admission, OIDC HTTPS key rollover with optional authentication context, HEC destination binding and queue status, encrypted tenant transfer and private service templates.

`make verify test-console-operations`, Ruff, all three Chromium workflows and `systemd-analyze verify packaging/console/*` passed. Two disposable roots used distinct agent builds. The intentional corrupt upgrade failed verification, paused the campaign and preserved the prior active selection. Tests exercised lost receipt recovery, stale control denial, timeout, retirement and independent rollback. Encrypted recovery verified seven records and rejected modified, truncated, wrong-scope, wrong-key, old-generation and overwrite attempts. The [two-minute local workload](PERFORMANCE.md#layer-8-two-tenant-exercise) delivered 1,434 unique events, 144 retries and 144 health samples across two tenants with 438 dashboard reads. In the separate same-host takeover regression all 128 new events remained present after leader termination. Readiness returned 36.7 ms after confirmed exit.

**Release status remains open.** Tests used disposable loopback providers and synthetic workloads. Signed installation changed only temporary directories. Service definitions were statically checked. Production acceptance still requires a supported serving environment, actual service transitions with running release verification, a real identity provider and SIEM, a confirmed OpenHomeSIEM interface, independently managed keys, representative sustained fleet and outage tests, multi-host redundancy, approved service objectives and independent security and privacy review. No percentage is inferred from local test counts.

## 2026-12-27 • Layer 8 identity, distribution and recovery

Added [console operations](docs/development/layer8-operations.md) for certificate-bound OIDC, credential rotation, time-limited support, independently signed task trust, tenant-specific backup, retention holds, audit collection, HEC forwarding and same-host standby recovery. The signed bundle reached the actual Go receiver. A synthetic create, exec, connect and exit sequence generated one high-priority alert and corresponding forwarded metadata. The local HEC fixture withheld confirmation and the next invocation recovered the pending acknowledgment. No third-party destination received data.

`make verify test-console-services`, Python lint and both Chromium exercises passed. The console fixture consumed an existing Linux heartbeat sample. The [final recovery run](PERFORMANCE.md#layer-8-console-recovery) retained 128 new deliveries at the 20,000-record limit with a 34.6 ms takeover after process exit. Tests used disposable loopback servers. No public deployment or enforcement was performed.

Open release gates include real identity provider and SIEM validation, verified OpenHomeSIEM interface, managed keys, automated fleet rollout, a supported serving stack, sustained tenant load and fairness, host-level redundancy and independent security assessment.

## 2026-12-27 • Layer 8 private management console

Implemented a loopback HTTPS console with certificate and passphrase authentication, tenant isolation, viewer, analyst, administrator and relay roles, incident status changes, Layer 6 case inspection, Layer 7 receipt handling, heartbeat inventory, two-person policy review, access management, audit history, backups and JSON metadata export. Chromium 161 exercised sign-in, a real synthetic Layer 6 timeline, triage, navigation, mobile width and logout. The API fixture verified scoped roles, cross-tenant denial, stale edits, permanent revocation, duplicate recovery and backup reopen. The inventory accepted a running native Linux collector sample and rejected an older sample. The test server stopped after verification. [Operation and remaining enterprise gates](docs/development/layer8-console.md)

## 2026-12-27 • Live governance, trust bundles and delivery

Added provisional Linux process-tree review, Codex app-server permission observation, signed scoped registry updates, a bounded authenticated journal and a mutual TLS relay. A real Codex thread reported its initial read-only sandbox and on-request policy. Approval replies were simulated. Native testing confirmed a worker write before exit, separate child attribution, blocking connect and pending connect. The first timeout-mode test missed the pending operation until the connect-result profile was enabled. The final native run retained 75 Python and 13 Codex version-query worker records. The retry fixture recovered a lost receipt with one stored remote copy. Go tests, vet, builds, targeted race checks and Layer 6 and 7 regression exercises passed. [Operational limits and remaining enterprise gates](docs/development/layer7-live.md)

## 2026-12-27 • Layer 7 independent approval and native worker attribution

Added separate task approval and supervisor signatures, scoped key validity and revocation, a Linux supervisor adapter and lifecycle-verified reports. A bounded native lab exercise captured 35 Python worker records and 13 Codex version-query records. It verified actual read and write verdicts in the Python control, incomplete lifetime rejection, altered approval and duplicate launch rejection, both key revocations, reconciled shutdown and BPF cleanup. Go tests, vet, builds, receiver and governance race checks and the Layer 6 and 7 loopback exercises passed. Real interactive approvals, live monitoring and centrally enforced trust remain pending. [Reproduction and limitations](docs/development/layer7-governance.md#independent-approval-and-launch-review)

## 2026-12-27 • Layer 7 offline task governance

The offline Linux evaluator verifies signed runtime task declarations against an exact authenticated snapshot. It correlates process lifetime and session windows, applies exact file-access and network-peer scope checks, and exports evidence references with a private audit receipt. An encrypted loopback fixture verified out-of-scope file access, an in-scope peer, overlap abstention, PID reuse, missing identity, the end boundary and failure of altered, cross-tenant and wrong-snapshot declarations. Go regression tests, vet, builds, receiver race tests and the Layer 6 and 7 loopback tests passed. Native launcher integration, centrally managed trust and live controls remain open. [Task contract and verification](docs/development/layer7-governance.md)

## 2026-12-26 • Layer 6 manual investigation

An analyst can open a Layer 3 or Layer 4 finding from an authenticated receiver snapshot and export a local HTML or JSON case. The case links the trigger, observed ancestry and bounded process context to exact source records and their digests. A separate private access receipt records the outcome and the digest of a successful export.

The loopback test reconstructed four synthetic events received out of order, checked each original record and verified both finding sources. Wrong-tenant and unknown-finding requests returned no case. Source ciphertext remained unchanged. Regression tests covered PID reuse, ambiguous ancestry, bounded context and a disconnected output reader. Go tests, vet, builds, targeted race checks and the Layer 3, 4 and 6 loopback tests passed. Capture continuity remains unknown without independent authenticated health records. Local access receipts do not provide independently administered audit retention. [Operating guide and reproduction steps](docs/development/layer6-investigation.md)

## 2026-12-26 • Layer 4 offline behavioral comparison

Implemented three endpoint behavioral models, approved reference fingerprints, holdout isolation, drift review and an event-level label evaluator. On 48 reference events and ten synthetic labeled holdout events, the behavioral models added five true positives and one false positive over Layer 3. One positive was missed by both. Go regression, vet, receiver build, targeted race checks and Layer 3 and 4 loopback exercises passed. Representative fleet precision, recall and live scoring remain unverified. [Operating guide and evidence](docs/development/layer4-behavior.md)

## 2026-12-26 • Layer 3 offline detection

Implemented five versioned Linux detection rules over an authenticated tenant and endpoint snapshot. Full Go tests, vet, the receiver build and race checks for detection and receiver packages passed. A loopback integration run accepted three submissions, retained two distinct events and reproduced both expected findings with the correct evidence. A 4,096-event benign fixture produced no findings. Production detection accuracy remains unmeasured. [Rules, usage and evaluation](docs/development/layer3-detection.md)

## 2026-12-26 • Layer 2 native replay and restore verification

Added pinned manual LAN replay and offline encrypted-store verification. All Go tests, vet and four binaries passed. The Ubuntu VM replayed a synthetic record to the main server. Outage, wrong server fingerprint and cross-tenant event denial retained the local queue. A valid receipt retired the event. Receiver restart preserved the encrypted record and an exact retry did not duplicate it. The restored copy authenticated with the original key and rejected a different key. Temporary artifacts were removed. Unattended signed service delivery, retention, automated trust, independent health and sustained performance remain open. [Native evidence](docs/development/layer2-private-lan.md#native-lab-evidence--26-december-2026)

## 2026-12-26 • Layer 2 private network build

Added an opt-in private IPv4 delivery path bound to a signed durable service policy, mutual TLS and an explicit receiver certificate pin. The receiver checks enrolled client certificates and source addresses, routes registry bindings to separate tenant and endpoint stores, and requires encrypted storage on the LAN. Existing loopback mode remains available. All four binaries compiled offline. The owner deferred tests and the VM stayed off. [Setup and remaining acceptance work](docs/development/layer2-private-lan.md)

## 2026-12-26 • Layer 2 ingestion lab

Started Layer 2 with the owner's authorization. The loopback-only receiver authorizes one pinned client certificate and endpoint, durably commits bounded synthetic event records and returns an exact-byte receipt. Retries return the same receipt, and conflicting duplicates are rejected.

All Go tests, receiver vet and the offline receiver build passed. A live loopback TLS smoke test verified a successful receipt, denial without a client certificate and identical retry without a second file. The unit test verified spool-independent reopen, interrupted staging cleanup, request bounds and refusal at capacity. No VM or cross-host test was run. [Receiver workflow and next gate](docs/development/layer2-lab-ingestion.md)

## 2026-12-24 • Restart recovery changes, build only

The service now verifies each queued record against the configured endpoint before starting capture, inventories the spool in batches, and logs aggregate reopening counts. The durable unit has a separate post-stop failure reporter. The health checker flags uncertainty about prior capture after a manager restart. A startup timeout has its own failure classification.

The sustained outage fixture previously removed its disposable queue immediately after detecting a new service invocation. It now attempts replay with the replacement while preserving the failed continuity result. All three Linux binaries compiled locally. The owner paused testing. The cause of the guest CPU stalls remains open and the audited estimate stays at 70%. [Implementation and limits](docs/development/linux-layer1-completion-audit.md#2026-12-24--restart-recovery-changes)

## 2026-12-24 • Second sustained outage attempt

The two-hour retry ended after about 41 minutes and 8,759 independently counted launches. The guest reported a 47-second CPU 2 soft lockup. systemd restarted the collector, which found 8,868 queued records. The fixture ended before replay and cleaned up the test service. The acceptance score stays at 70%. [Retry evidence](docs/development/linux-layer1-completion-audit.md#2026-12-24--second-sustained-outage-attempt)

## 2026-12-24 • Verified replay after a controlled collector restart

During a receiver outage, the Ubuntu VM kept all 29 previously published records byte-for-byte through a controlled collector restart. It subsequently delivered all 49 records queued before reconnect and retired 72 in total with verified acknowledgments. The interrupted collector reported an unknown capture tail. A separate short mixed run with TCP flow enabled replayed all 100 outage records and durably delivered 181 unique records, including ten flow observations. The audit remains 70%. The two-hour case and host-side diagnosis of the 52-second guest stall remain open. [Evidence](docs/development/linux-layer1-completion-audit.md#2026-12-24--recovery-verification)

## 2026-12-24 • Native regression and continuity attempt

Local Go tests, vet, one-job builds, and the Ubuntu 6.8.0-155-generic scoped namespace regression passed for `5c87d48`. The two-hour outage trial ended after about 42 minutes and at least 8,693 controlled launches. A guest CPU stalled for 52 seconds and systemd restarted the test service on its 25-second watchdog. The replacement found 9,306 published records. The run ended before replay. The accepted score remains 70%. [Evidence and next gate](docs/development/linux-layer1-completion-audit.md#2026-12-24--native-regression-and-continuity-attempt)

## 2026-12-24 • Scoped flow, namespace and durability implementation

Linux Layer 1 adds opt-in active-open TCP state correlation and additional namespace identities in schema 0.19. The durable service can select TCP flow, module lifecycle, and UTS/network namespace creation profiles. Replay now requires a completed spool directory sync after any uncertain rename or removal. Retry delays are randomized within the existing bounded exponential schedule.

Clang generated the embedded activity object and all three local binaries compiled offline. Testing was deferred by the owner. The audited estimate remains **70.00%**. Passive and complete flow coverage, broader telemetry, the sustained outage, and sudden power interruption remain open. [Implementation evidence and remaining gates](docs/development/linux-layer1-completion-audit.md#2026-12-24--build-only-implementation)


## 2026-12-24 • Local Layer 1 reliability follow-up

The supervisor bases heartbeat deadlines on sample age. Current Linux collectors advertise a monotonic clock, and older collectors use a checked UTC fallback. Stale and duplicate samples cannot extend a deadline. Optional lab pause recovery can use a scheduling sample that overlaps the missed deadline and still requires new collector data within the existing grace window. These changes have local tests and await native regression and the full continuity trial.

Offline spool recovery can resume after verifying exact bytes, IDs and timestamps in the destination. A wire fixture reproduced rejection of a valid supplementary-group list. The decoder now accepts the bounded list at its registered field, and a regression verifies that its exact bytes survive spool delivery. The acceptance score remains 70%.


## 2026-12-23 • Short heartbeat diagnostic

A 180-launch outage and 20-launch recovery passed with all 498 original spool IDs delivered and the same service invocation. A concurrent NUC witness emitted a three-second silence alert and the guest measured a 7.569-second sample gap. One health gap was recovered. The launcher now records timing details on heartbeat expiry. The long gate stays open and the audited estimate is 70%. [Diagnostic evidence](docs/development/linux-acceptance-2026-12-23.md#short-heartbeat-diagnostic)

## 2026-12-23 • Ubuntu -155 native acceptance

**70.00% audited.** The network and IPC milestones advance from 0.50 to 0.75 each. Native tests matched IPv4 and IPv6 UDP results, TCP lifecycle and transfer observations, UNIX and FIFO activity, a System V shared-memory ID and a conventional D-Bus connection request. Scope, field accuracy and teardown were checked. Complete network flow correlation, richer IPC outcomes and broader environments remain open. The other milestone scores retain their preceding weights. The updated total is 14.00 out of 20.

Fresh evidence covers controlled exec and lifecycle observations, exact durable replay, short outage and receiver restart, kernel module removal, service boot and crash recovery, ext4 exhaustion, encrypted key replacement, signed policy withdrawal and private package changes. The first native runs exposed verifier, UDP send and file close coverage defects and a hidden spool staging entry in the delivery fixture. All four were corrected and rerun. The two-hour continuity trial failed before replay after a missed heartbeat changed the service invocation. The last receipt showed 3,544 records pending, with an unknown capture tail. Sudden power-loss needs the VirtualBox host. [Test evidence, measurements and limits](docs/development/linux-acceptance-2026-12-23.md)


## 2026-12-22 • Service follow-up after 1b505ef

The accepted estimate at this checkpoint was **67.50%**. [Implementation, exact limits and build hashes](docs/development/linux-service-followup.md). Generated the BPF bindings and compiled the three Linux binaries offline. Python package transactions and systemd templates have source-only status. Testing was explicitly deferred. No guest access, service changes or new benchmark evidence.

| Milestones | New implementation | Remaining engineering or validation |
| --- | --- | --- |
| 1–3 | Leader exit-entry parent snapshot, bounded live parent comparisons, cross-session history timeline | Direct reparent timing, collection gaps, PID reuse and lifecycle regressions |
| 4–10 | Ten opt-in evidence hooks, extended syscall results and signed cgroup attribution | Asynchronous completion correlation, complete flow lifetime, group lists beyond the prefix, container lifecycle discovery and native field checks |
| 11–14 | New profile negotiation, 0.18 validation and scoped workload provenance | Migration fixtures, malformed input, capability degradation, counter and overhead validation |
| 15–16 | Exact payload retirement, shared decode, bounded storage retries and history maintenance | Long outage, real disk saturation, interruptions, sustained throughput and latency outlier investigation |
| 17–18 | Supervised policy cancellation, delivery expiry and operator-approved issuer transition | Independent protected state, recovery exercises and external issuer provisioning |
| 19–20 | Collector syscall restrictions, conditional boot key recovery and isolated signed package transactions | Independent loader/service identities, key custody, package rollback, reboot and sudden power loss |

The owner requested coding without tests. No acceptance gate moved. A production receiver, fleet issuer and orchestrator integration are separate external dependencies. No Layer 2 implementation.


## 2026-12-22 • Implementation update · 67.50% accepted estimate unchanged

[Build hashes, operational details and limits](docs/development/linux-service-implementation.md). Generated the new BPF bindings and compiled the agent, spool helper and release launcher offline as the regular user. This includes the previous retained-history work. No tests, VM connection, installation or privileged runtime actions this increment. Earlier test results apply only to their original builds.

| Milestones | Implementation delta | Remaining gate |
| --- | --- | --- |
| 1–3 | Prior lifecycle history included in build | Regression, PID reuse, reparent and gap semantics |
| 4–10 | Optional scoped file, internet and UNIX socket, credential, mapping and namespace hooks | Native outcomes and losses, asynchronous I/O, flow correlation, group membership, broader kernel and IPC activity, container attribution |
| 11–14 | Profile selection, 0.17 validation, per-PID scheduling and loss receipts | Dynamic degradation, migration corpus, starvation and counter reconciliation |
| 15–16 | Offline key changes, pressure and delivery health | Interrupted rotation, crash, filesystem recovery and sustained workloads |
| 17–18 | Foreground authorization monitoring, local CSR maintenance and signed receiver CA updates | Protected floors, issuer changes, managed renewal and denial exercises |
| 19–20 | Inactive maintenance units, optional delivery override and signed release catalogue | Least privilege, reboot, catalogue rollback, package lifecycle and recovery |

At that checkpoint, supervised configuration revocation and independent privilege separation remained open. External issuer approval, trust distribution and a receiver that durably deduplicates before acknowledgment require separate interfaces. No production Layer 2 service was added.


The owner authorized autonomous Layer 1 laboratory development, including the verified toolchain, bounded privileged tests and local commits. The first Linux amd64 successful-exec sensor is implemented and verified for controlled observation on Ubuntu 24.04.5, kernel 6.8.0-151-generic. The passed M1 laboratory gate is recorded in the [evidence record](docs/development/linux-exec-m1.md).

## Completed

- Built a C eBPF tracepoint program and pinned bpf2go bindings, embedded the verified object, and wired cilium/ebpf map, link and ring-reader lifecycle. The default profile captures only exec TGID and timing. The opt-in lab mode adds event-time parent, real credentials, comm, tracepoint filename and boot-scoped process identity.
- Added a versioned JSON producer and reader, explicit field status, configured endpoint UUID, monotonic capture time, UTC receipt time and immutable provenance.
- Exercised native load and CO-RE, successful and failed exec, fork-only controls, both CPUs, repeated exec, process fields, cancellation, output failure, ring saturation and BPF object cleanup. Stored sanitized outcomes.
- Installed the official checksum-verified Go toolchain under the development user. Reused the installed Ubuntu Clang, LLVM, libbpf headers and bpftool. Documented the [sandbox limitation](docs/development/codex-sandbox.md).

## Current gate

See the [test disposition](docs/development/linux-exec-m1.md) and [measurements](PERFORMANCE.md). A feature test on a single boot grants laboratory evidence for that combination. M1 passed on this boot. The [process creation and last-thread termination increment](docs/development/linux-lifecycle.md) also passed on this boot. The [stable parent edge increment](docs/development/linux-ancestry.md) also passed including controlled reparenting. A [scoped regular-file open profile](docs/development/linux-files.md) passed the bounded lab increment. General file activity and cross-kernel coverage remain pending. A [scoped synchronous IP stream connect profile](docs/development/linux-network.md) passed on isolated IPv4 and IPv6 loopback. Broader network coverage remains pending. The [scoped credential commit profile](docs/development/linux-credentials.md) passed. The [scoped memory protection profile](docs/development/linux-memory.md) passed. The [kernel activity preflight](docs/development/linux-kernel-activity.md) verified no-op attachment at both module lifecycle hooks. Module load and unload event verification stays pending an explicitly approved disposable Ubuntu VM. The [IPC and UTS profiles](docs/development/linux-ipc-namespace.md) passed on this boot. The [portable collector contract, bounded delivery and runtime health](docs/development/delivery.md) passed their lab checks. [Encrypted offline buffering](docs/development/offline-spool.md) passed local synthetic persistence and replay checks. The [signed startup and authenticated loopback delivery](docs/development/lab-trust.md) checks also passed. The [private bundle and read-only diagnostic service](docs/development/lab-staging.md) passed offline staging and unit validation. Positive module-event verification, representative workloads, persistent unattended service operation and distribution validation remain pending. Cross-platform adapters, enforcement and deployment retain their separate gates.

## Linux Layer 1 completion audit

The [20-milestone audit](docs/development/linux-layer1-completion-audit.md) estimates 63.75% of the original Layer 1 milestones complete using equal weights and explicit partial credit. Exec milestone M1 remains passed for its laboratory scope. The full Layer 1 acceptance gate stays open. Fresh native tests independently verified process creation, termination and reparenting, scoped telemetry, loss, and shutdown. Signed release activation, upgrade and authorized rollback passed with staged private artifacts. Transient systemd supervision produced 40 validated events and five heartbeats with terminal reconciliation. Capability denial exhausted exactly two attempts. Both runs left no residual BPF object IDs. No persistent unit was installed or enabled.

Added a managed loopback trust profile with peer URI, full CRL and sequence floor. Verified renewal, expiration and revocation using ephemeral credentials. Fixed spool delivery after retention expiry, with a failing-before and passing-after regression. Go unit, vet, race and module integrity checks passed. Three built binaries had no matches in the binary-mode Go vulnerability scan. The [current paired benchmark](PERFORMANCE.md) measured 1.800 percentage points mean added workload CPU and a 27,009,024-byte peak RSS with a noisy third pair.

The next acceptance work covers continuous service privilege separation and recovery, managed trust bootstrap/rotation and clock recovery, distinct-binary signed package updates and recovery, mixed-profile performance and fault testing. Positive module lifecycle verification awaits explicit authorization on an isolated disposable Ubuntu VM. No module was inserted or removed on the development NUC. The audit carries the unsupported platform and unpublished distribution gates. [Decision record](docs/adr/0008-lab-release-trust.md)

## 2026-12-16 regression and acceptance work

The [20-milestone audit](docs/development/linux-layer1-completion-audit.md) now estimates 66.25% completion. Optional cgroup-scoped scalar file read/write observation advanced file activity coverage while preserving open-only behavior. A separate network namespace opt-in matched procfs without changing the prior UTS-only profile. Native process lifecycle checks now include wait-verified group exit codes and fatal signals. Offline endpoint CSR enrollment and rotation passed with an ephemeral operator CA. The lab collector cleared runtime thread capabilities after attachment and retained delivery, counter heartbeats and cleanup. Signed upgrade and recovery passed with different collector binaries. systemd restarted the bounded service exactly once after an injected crash and the replacement run reconciled. Offline storage recovered a real killed writer and a kernel ENOSPC on a private bounded tmpfs. The 90-second active synthetic lifecycle benchmark drained 364 records with no observed loss. The audit records remaining Linux-only implementation and isolated verification work.

## Additional Layer 1 implementation

Added cgroup-scoped anonymous pipe observations, offline operator-authorized certificate issuance and revocation publication, and a staged non-root service template. A transient non-root service and the updated signed supervisor passed their native checks. The process-crash spool test passed with ext4 backing. Guest reboot, sudden power interruption and kernel module lifecycle still require disposable test targets. The [acceptance audit](docs/development/linux-layer1-completion-audit.md) preserves the original full gates.

Two 60-second active mixed-profile arms reconciled all 2,100 records without observed loss. The original audit estimate remains 66.25%. [Performance details](PERFORMANCE.md)

## Acceptance-gate execution

Mapped the remaining evidence predicates for all 20 milestones, with dedicated service, guest recovery, and future Layer 2 interface requirements. Added authenticated offline revocation import with a synchronized local rollback floor. A transient service recovered from SIGKILL and reconciled a manager-driven graceful shutdown. A staged template enabled and disabled under a disposable filesystem root. Prepared a read-only guest boot witness for the required isolated certification. [Exit checklist](docs/development/linux-layer1-exit-checklist.md)

The startup-order retest reconciled 2,172 mixed-profile records with zero observed loss. The historical 1.023-second capture-to-reader outlier did not recur. The largest observed capture-to-reader delay was 138.363 ms, and the running tails still need investigation. [Measurements](PERFORMANCE.md)

## Dedicated VirtualBox guest

Verified SSH, VirtualBox identity and the matching Ubuntu and kernel releases. Transferred and verified binaries and test fixtures while retaining the repository on the NUC. The guest passed signed artifact install, upgrade and rollback, offline unit validation, trust lifecycle checks, and three process-crash recovery checkpoints on ext4. Prepared a minimal matching-kernel module and bounded guest acceptance fixtures. Guest sudo requests a password and the host snapshot is unverified. Live service, guest reboot, module lifecycle, isolated ENOSPC and privileged performance tests remain pending. [Guest evidence and manual VirtualBox steps](docs/development/linux-virtualbox-acceptance.md)

## Authorized disposable guest acceptance

Verified the snapshot by owner attestation and rechecked the guest identity, passwordless sudo and artifact hashes. The reviewed module emitted formation and teardown and was removed. Signed activation, upgrade and rollback, native telemetry and failure cleanup passed. Corrected the install fixture's directory traversal permissions under umask 077. The dedicated non-root systemd instance reconciled two sessions before reboot and two after automatic boot startup, with empty capability sets on all 16 checked application threads in each boot. Removed the service fixture and verified absence of its four observed BPF objects. Replayed committed records from a separate ext4 image across the same reboot and passed real ENOSPC recovery on a different 12 MiB image. The [completion audit](docs/development/linux-layer1-completion-audit.md) now estimates 67.50%. Hard power interruption remains a separate, operator-driven VirtualBox test.

The final VirtualBox regression added successful optional file I/O and network namespace controls. The two paired 90-second mixed-profile runs reconciled 1,552 records with zero observed loss and a 1.895 ms capture-to-reader maximum. [Performance evidence](PERFORMANCE.md)

## Continuous durable exec collection

The disposable Ubuntu guest ran the signed durable systemd unit as the dedicated user. The initial invocation stayed active for 26.34 seconds before the test killed the supervisor. systemd restarted it and offline replay authenticated 47 unique records spanning two sessions. The guest then rebooted and started the enabled service automatically. Replay authenticated all 47 earlier IDs and 313 additional IDs. The final session reconciled 227 kernel submissions, collector writes and encrypted records after 55 heartbeats. The sampled application threads had empty runtime capability sets on both boots.

The spool now supports offline key rotation with interrupted-run recovery and preserves the original event IDs, ordering and retention age. The regression killed rotation after a synced replacement, resumed with both keys and reauthenticated both events with the replacement key. The original 20-milestone criteria remain in the [completion audit](docs/development/linux-layer1-completion-audit.md). Use the [VirtualBox host procedure](docs/development/linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) for sudden power-loss testing. The host procedure is pending.

The guest also verified offline key replacement through the installed unit, preserving six event IDs and collecting two new ones after restart. A 90.32-second synthetic arm independently matched 278 launches and reconciled 343 durable records without observed loss. The baseline and active pacing differed, so the pair is an operational measurement and leaves comparative performance acceptance open. See [measurements](PERFORMANCE.md) and the [acceptance audit](docs/development/linux-layer1-completion-audit.md).

The guest capacity test authenticated all 4,096 records, preserved 351 existing event IDs, confirmed the final available append and reported three unconfirmed writes with unknown tails. The manager stopped restarting at its configured limit. The guest fixture and its dedicated account were removed.

The extended native lifecycle fixture matched ten controlled events covering ordinary clone, a child with PID 1 in its own namespace, SIGTERM and SIGUSR1. The session reconciled all 16 writes. Decoder mutation testing covered 4,096 deterministic inputs. The full audit estimate remains 67.50% because the outstanding criteria still apply.

## Concurrent durable delivery · 2026-12-17

The signed supervisor can now send events to an explicitly configured local mutual TLS receiver while the scanner keeps writing to the encrypted spool. After a connection failure or wrong receipt, the sender retains the record and retries with bounded backoff. A verified matching receipt is counted separately from a synced spool removal. A permanent rejection retains the record and stops that sender. The test receiver runs only on the disposable guest.

The short guest run persisted 25 controlled execs during an outage and verified 20 more while recovering. It reconciled 59 receiver records, including one already pending at startup, and all 59 durable removals. The receiver committed an event and exited before sending its acknowledgment. HELIOS retried the same event, the receiver stored one copy, and a conflicting duplicate received HTTP 409. Six send attempts were unconfirmed, no records were missing, the queue drained to zero, and the collector remained in one invocation. See the [completion audit](docs/development/linux-layer1-completion-audit.md).

The two-hour profile was started on the disposable VM. A disk-use probe showed that a recursive directory scan could race an atomic staging-file rename. The fixture now counts allocated blocks for stable, published records during the offline phase and allows space for one staging record. The two-hour trial was restarted with that correction. The long acceptance result is pending.


## Guest watchdog and rerun fix · 2026-12-17

The prior soak ended before reconnecting the receiver. The last checkpoint recorded 12,000 controlled launches. A watchdog timeout coincided with an 11.9-second guest clock-readout interval. A later invocation failed on the prior manifest. The loopback fixture now has per-run private state and an explicitly scoped pause-recovery policy that requires fresh health.

The native regression kept the same collector through a 12-second unit pause and drained 57 unique records to an empty queue. The separate stopped-child control triggered systemd restart and reported an unknown tail. The baseline unit retains its existing watchdog configuration. A corrected two-hour trial was started, and its final result remains pending.

## Guest scheduling investigation · 2026-12-17

The second two-hour attempt failed. At 08:21:35 UTC the guest reported a CPU 3 soft lockup lasting 39 seconds and a 38.823-second clock-readout interval. The service missed its 25-second watchdog. On restart it opened 12,403 records and added 129 before fixture teardown. Zero records were acknowledged because the receiver was still offline. This run cannot establish uninterrupted capture or delivery. The last five-minute report of 12,000 launches was a checkpoint. Host logs are unavailable here.

Added a one-hour diagnostic, guest timing samples and paced recovery after a launch delay. Both simulated timing regressions passed. The new diagnostic started at 09:03 UTC with a separate SSH timing observer. No watchdog limits changed.

## One-hour guest diagnostic · 2026-12-17

The 09:03 UTC run completed the 18,000-launch outage. During replay two independent guest observers measured long scheduling gaps. The kernel reported CPU 3 soft lockups at 10:07:49, 10:13:02 and 10:14:45 UTC. The owner also closed and resumed the guest during this investigation. This confounds attribution. The last read-only sample counted 18,706 unique receiver records, including background activity. The final invocation reopened 1,623 records, added 95, retired 1,408 and had 310 pending at fixture cleanup. The live deadline failed. Cleanup checked four owned BPF IDs. Exact controlled PID coverage was not established.

The test now records the initial backlog, short-circuits repeated scans during replay and allows a separate diagnostic drain after a failed live deadline. It still fails on a missed deadline or changed invocation. A limited CPU run began at 10:16 UTC.

The owner deferred the limited CPU test before the receiver started. Cleanup verified four owned BPF IDs and the inactive unit. No completion credit.

## Live endpoint revocation · local Linux

The durable lab launcher supports opt-in client revocation alongside managed receiver checks. A loopback TLS regression verified missing data denial, valid delivery, signed revocation during the same client lifetime, rollback denial, malformed input and symlink denial. Transport and drain race tests passed. Client verification parses the presented DER rather than trusting a cached leaf. Systemd integration remains deferred with the VM. Remote distribution and independent revision protection remain open.

## Signed configuration checkpoint · local Linux

An optional -config-state-dir on signed foreground runs records the highest verified sequence, payload digest, scope and last accepted Unix second in a dedicated owned 0700 directory. The agent takes an exclusive lock and synchronizes the staged file and directory before attachment. A signed revision can advance the local floor even if subsequent attachment fails. Identical current retries remain allowed. Configuration and agent race tests passed. This is local rollback detection only. An operator must retain a trusted external minimum and protect the directory from deletion or restoration.

## Extended credential telemetry · local Linux

Added saved and filesystem IDs and three capability masks to scoped credential transitions. Repeated generation produced the same eBPF object. Offline CO-RE checks applied relocations across 15 programs with the local 6.8.0-151-generic BTF. The extended ABI test and legacy JSON round trip passed. make verify build-lab passed. The 15-second single-worker decoder fuzz smoke test reported only eight executions, insufficient for broad assurance. No native attachment performed.

## Debian package testing · local Linux

Two independent builds each of lab versions 0.0.1 and 0.0.2 produced matching digests. Temporary Ed25519 keys authenticated manifests. Wrong keys and modified archives were denied. Non-root dpkg installed, upgraded and purged in a disposable alternate root. The host needrestart status logger tried to touch /run/needrestart/unpacked and was denied. No permissions were changed and the dpkg log was redirected to the temporary root's parent. Package versions used the same binaries. Native installed service upgrades, real release keys and interrupted upgrades await separate validation.

### M18 · local renewal workflow

The Linux identity CLI integration passed initial enrollment, suppression of premature requests, due CSR generation, separate lab issuance, renewal and idempotent activation. Revoked renewal, wrong trust domain and CRL rollback were denied. The issuer and client remain separate. A trusted remote authorization service and delivery mechanism, scheduling and live credential replacement remain open.

### M5 · opt-in stream connect return values

The scoped profile can now preserve negative hook results, including refused and pending connections. Local ABI, schema, opt-in restriction and offline relocation tests passed. The guest test is prepared. Nonblocking completion, server activity, UDP and flow lifetime remain open. No score change.

### M13–M16 · durable mixed handoff

Added opt-in lifecycle and mixed cgroup delivery with an explicit type allowlist and service readiness checks. The local synthetic exercise matched 1,500 of 1,500 records after encrypted storage and reopen. Profile, race and Python witness tests passed. Full local build, test and vet passed. The guest mixed and sustained outage runs are deferred. No guest access or score increase for this change.

## Local regression checkpoint · 2026-12-17

The shared histogram now supports opt-in durable append and capture timing. A second synthetic mixed run persisted and matched all 1,500 records. See PERFORMANCE.md. The 30-second single-worker event decoder fuzz run completed 84,966 executions after limiting minimization time. The full Go suite, vet, lab builds, targeted race suite, three guest fixture unit tests, identity CLI test and artifact-only release regression passed. The release regression used distinct agent binaries and passed interrupted staging, signature validation, tamper denial, replay denial and signed rollback. The shared collector, configuration, transport and schema packages cross-built for Windows amd64 and Darwin arm64. No native cross-platform claim.

The local diagnostic reported seven matching embedded objects and readable BTF. Unprivileged tracepoint metadata access was denied as expected. No native program load, VM access or system installation was performed in this increment. Current SHA-256 digests are 89f8649a32d98c4fd26b88cd224671aa11a843f085da9ad7d0bf7688ea005f4a (agent), a20abb9fe2b8b749fe14dbb5a92ab2fcc039cf6590c0843e4236a71b324cd672 (spool) and 7f67d36db24ba3fc9a4af2770d919afd531269b338ba59f420a3dba13c892f4e (release helper).

Open gates include expansion beyond the current scoped sensors, native verifier and field checks, durable service integration, independently protected trust state, service credential replacement, package signing operations, representative sustained measurements and isolated outage, crash and power-loss acceptance. The owner deferred VM testing until final validation. The audited estimate remains 67.50%.

### M3 and M15 · retained ancestry and offline recovery

Unprivileged race tests passed for reconstruction after encrypted spool reopen, out-of-order timestamps, simulated PID reuse and missing parent records. Recovery copied one authenticated record from a five-entry damaged fixture, preserved age and source contents, rejected two entries and reported one expired and one staged entry. Cancellation, active-writer refusal and nonempty destination denial passed. Permanent post-ack history, native PID reuse, real filesystem damage and power interruption remain pending. No score change.

### 2026-12-17 · M4–10, M12 and M15 · syscall results

Read-only NUC check found 49/49 named exit formats with the expected signed ret layout. Regeneration matched SHA-256 46448c210158f1ff962206445b6476088f0108239b2a51fcdba71214ae9ef8cf. Local BTF-enabled make verify and build-lab passed, along with targeted race tests (loader, schema, agent, supervisor), 147 synthetic outcome round trips, scope and malformed input checks. Unprivileged diagnostics verified all eight objects and reported tracefs access denied as expected. Artifact-only signed installation, upgrade, rollback, interruption, tamper and replay cases and offline identity regressions passed. Guest fixture syntax checked only. Native verifier, cookie association, workload coverage, overhead and durable replay still pending. No guest access or module changes. Estimate remains 67.50%.

### 2026-12-17 · M16, M19 and M20 · external service check

The independent check reported down and exited 1 for a missing local unit. Race tests covered fresh, stale, prior activation, future timestamp, watchdog failure, missing and duplicate properties, invalid UUID and oversized responses. Vet and systemd-analyze verify passed with the executable path redirected to the local build. Inert signed package reproducibility, wrong-key and tamper rejection, temporary dpkg installation, upgrade and purge passed. The unprivileged host needrestart marker was denied on both unpack operations. No NUC service installed. Guest watchdog fixture updated and syntax checked. Positive live heartbeat, restart and timer persistence still require guest validation. No change to 67.50%.

### 2026-12-17 · M17 · configuration signer rotation

Offline signed foreground delegation, replacement, suspension and sequence bounds implemented. Agent and configuration race tests passed including staged interruption, substituted root, clock rollback and resumption. Independent OpenSSL fixture exercised the built agent through inherited pipes and passed retry, conflict, replacement, retired signer, suspension rollback and override checks. BTF-enabled verify, vet and lab builds passed. Managed launcher enforcement, externally protected floors, positive guest attachment, live revocation, clock recovery and abrupt interruption remain open. No score change.

### M2 · additional lifecycle controls

The unprivileged C fixture compiled with warnings as errors. clone3, CLONE_VFORK and shared file table and filesystem context children each agreed with the independently waited PID, parent and exit code 19. Controlled exits 127 and 255 and SIGALRM and SIGUSR2 matched wait results. Guest linux_lifecycle.py --extended-only must still compare these results with captured identities, ordering, duplicates, loss and exit status. No new sensor acceptance credit.

### M3, M13 and M15 · minimal durable execution identity

Added opt-in identity correlation without execution paths, names or credentials. Two builds of the exec object matched SHA-256 9cdecdbaa3412b8c92e63111a349e4a7b0380ebfa98148644e883677803e407c. Local BTF-enabled make verify, lab builds and race tests for the loader, supervisor, configuration and agent passed. Three unprivileged guest witness tests passed including identity, parent and privacy negative cases. Updated agent SHA-256 0c30ae763009bbe5b679058019a28dc76233c87eaa259fb60b47a579a7194f14. Native attachment, mixed replay and PID reuse pending. Historical M1 evidence covers the earlier binary. Estimate unchanged.

### 2026-12-17 · M13–15 and M18 · local mixed outage and replay

The short delivery race suite and vet passed. The 63.22-second synthetic loopback test stored and verified all 600 unique events across four profiles with 10 retries, two duplicate deliveries safely deduplicated, 600 retired and zero pending. See PERFORMANCE.md for the combined CPU and memory measurement. The rebuilt agent also passed the authority and artifact-only signed upgrade and rollback regressions. Two attempts to reach the authorized guest returned an SSH timeout followed by no route to host. Machine identity and sudo could not be verified. No guest changes or privileged NUC sensor operations were performed. Native guest workloads, full two-hour acceptance, scheduling fault attribution and the [VirtualBox power interruption test](docs/development/linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) remain open. The local run adds evidence without closing the wider gates. Estimate remains 67.50%.

### M3 and M15 · implementation only, validation deferred by owner

Added optional bounded encrypted post-ack lifecycle history with a separate endpoint-specific key, retention counters, and offline history-lineage and history-parents queries. Parent comparison requires a matching session, process identity and PID. No compilation, tests, VM access or deployment in this increment. Existing acceptance evidence does not cover this code. No score change. Remaining gaps include live reparent event coverage, continuity across sessions, independent deletion while stopped, credential rotation and failure-path validation.
