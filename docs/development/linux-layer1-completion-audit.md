# Linux Layer 1 completion audit

## 2026-12-27 • Guest delivery, crash recovery and continuity

**70.00% accepted (14.00/20) remains unchanged.** Rebuilt the lab tools with one job as the development user. Verified SSH host key, disposable VirtualBox identity, sudo and transferred digests on Ubuntu 24.04.5, 6.8.0-155-generic. The following results supersede the missing runtime evidence for the specific paths exercised. Local aggregate evidence is in the private build directory `build/verification.g95KljWc`.

| Milestones | Result | Observed evidence |
| --- | --- | --- |
| 1–5, 9, 14–16, 18–19 | Passed short mixed delivery | `mixed.log` recorded 25 controlled executions offline and 20 during recovery, 107 queued records and 194 unique records at the guest mTLS loopback receiver. One service invocation, 16 capability-free threads. All offline IDs delivered. Mixed counts included process create, exec and exit, file open, read and write, IPC pipe and socketpair, TCP connect and flow. |
| 14–16, 18–19 | Passed controlled restart | `restart-replay.log` verified 32 encrypted records unchanged across interruption. The agent reported an uncertain tail. All 52 pre-reconnect IDs arrived, 75 unique records overall. Both delivery tests retried a lost receipt, denied a conflicting duplicate and reconciled the remaining on-disk IDs at stop (7 mixed, 3 restart). The fixture removed its temporary state after verification. |
| 15 | Passed process termination and ENOSPC | `fs.log` recorded child termination after file sync, rename and directory sync. Non-root disk-full recovery passed on 256 KiB tmpfs and a 16 MiB ext4 loop image inside a private guest mount namespace. |
| 14–16, 19 | Failed continuity diagnostic | `diagnostic.log` and `diagnostic.err` recorded 180 launches, 250 queued, a 20.887 s sample gap and a stop command exceeding 12 s. At 16:24:22 UTC the guest kernel reported a 21 s soft lockup on CPU 2. The concurrent live observer also stopped. Guest cleanup ran. The cause needs correlated host scheduling, power and VirtualBox logs. |

No deadline was relaxed. A new two-hour 36,000-launch run needs stable scheduling. The [host power-loss exercise](linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) remains pending. Neither process termination nor loopback replay establishes physical power-loss recovery or persistent fleet delivery. The separately encrypted live viewer adds no acceptance credit.

| Artifact | SHA-256 |
| --- | --- |
| helios-agent | `eeb859792c2fd015dcf7f55816513c8b11749ab2c53415ecc7f8d49666f620af` |
| helios-labspool | `e9c6166f2e168338fff1ac568b02279ac085024871082f21561821102b8f4a92` |
| helios-labrelease | `3119e94931dcc070cba06b31cec2d0cbe906efa4932dc6e3963a12ad573ea2e2` |
| spool.test | `73ef51ad9041a61948bf35a34c5836e7191844d4dbaa7ab3feb973d0f9e487ca` |

## 2026-12-24 • Restart recovery changes

**70.00% accepted (14.00/20).** Offline compilation completed as the regular development user. The owner paused testing. The new code, service template and fixture have no runtime evidence. Earlier results apply to the builds listed with them.

- **Milestones 14–16 and 19.** A replacement service checks the endpoint on every authenticated queue record before admission. It reads directory listings in batches of 256 and builds the ordered index once. A nonempty reopen or partial-stage cleanup emits counts, ciphertext bytes and elapsed inventory time. Systemd can emit an independent failure record when the main process dies before its terminal receipt. The checker flags prior capture uncertainty when the manager reports automatic restarts. The startup deadline now produces `startup_timeout` separately from a missed runtime heartbeat.
- **Milestones 15 and 18.** On detecting a service interruption during a long offline workload, the fixture stops generating launches and records the published IDs visible at detection. If the replacement becomes ready, the fixture attempts authenticated loopback replay and reports delivery and controlled PID discrepancies. It retains the original continuity failure even if replay reconciles. The temporary fixture still removes its lab service, credentials and data at teardown. An inventory taken after a stall cannot establish the number of events missed during the stall.
- **Open cause.** The NUC workspace contains neither a matching VirtualBox host log nor access to the host manager. The guest CPU stalls, the 36,000-launch continuity gate and sudden power interruption remain unresolved. The watchdog deadlines and signed release expiry still apply.

| Local artifact | SHA-256 |
| --- | --- |
| helios-agent | `eeb859792c2fd015dcf7f55816513c8b11749ab2c53415ecc7f8d49666f620af` |
| helios-labspool | `c1dab380be5f1c48ce14f852ddf2d5b7149f79cb2cdd2c58cf9fca01a065fbcb` |
| helios-labrelease | `9dafd7308f26e6911613c7ace09d3144594827c51111382da1c621b1126ee04f` |

## 2026-12-24 • Second sustained outage attempt

The same checksum-verified Ubuntu guest artifacts from `5c87d48` started the 36,000-launch attempt at 08:00:45 UTC. At 08:40:50 UTC the guest reported a 47-second CPU 2 soft lockup and systemd reported its 25-second watchdog timeout. The guest timing witness measured a 49.685-second sample gap at roughly the same time. The test counted 8,759 launches at the delayed-launch checkpoint and failed when the collector changed invocation.

The replacement found 8,868 queued records, recovered one partial write, persisted 252 additional records and stopped with 9,120 pending. There were zero durable acknowledgments and zero retirements during the run. The fixture exited 1 at 08:42:03 UTC and verified cleanup of its four owned BPF IDs. The original invocation's capture completeness and the cause of the guest CPU stall remain unresolved. Compare the VirtualBox host logs at 07:35:40 and 08:40:50 UTC before another sustained attempt. The Linux Layer 1 accepted estimate stays at **70.00% (14.00/20)**.

## 2026-12-24 • Recovery verification

**70.00% accepted (14.00/20).** The approved Ubuntu VirtualBox guest ran kernel 6.8.0-155-generic with checksum-verified binaries from `5c87d48`. The following runs used isolated fixture state. No system module or host power action was performed.

| Check | Result |
| --- | --- |
| Delivery after interruption | Passed. A controlled collector-only stop invoked the missing-heartbeat path and systemd restarted during the receiver outage. All 29 previously published ciphertext files matched byte-for-byte after restart. All 49 records present before reconnection arrived. The test retired 72 total with verified acknowledgments and authenticated the two records remaining at stop. The original invocation recorded an unknown capture tail, and the replacement stayed active through replay. A repeat with exact-byte comparison at offline replay preserved 41 ciphertext files, replayed all 61 queued IDs and retired 84 records with verified acknowledgments. |
| Normal and expanded mixed delivery | Passed. The normal rerun replayed all 95 offline records and acknowledged 172 unique records. The TCP flow variant replayed all 100 offline records, acknowledged 181 unique records and retired ten TCP flow observations. Both verified all 45 controlled execs, deduplicated the lost acknowledgment and rejected a conflicting duplicate. No counted kernel loss. The TCP flow variant measured capture-to-sync p95 bounded by 268.435 ms and a maximum of 287.196 ms over 188 persisted records. |
| Native flow and namespaces | Passed within the tested scope. IPv4 and IPv6 each produced one established and one refused active open, with four cookie and opening-time lifetimes, correct opener and cgroup, no passive or out-of-scope flow and zero counted loss. The namespace switch matched eight inode values from procfs, including the four new fields. |
| Spool faults | Passed. Guest process-kill recovery passed at the file sync, rename and directory sync checkpoints. Local and guest descriptor-fault checks verified that online and offline replay are blocked while directory sync fails, and that the exact bytes and retirement state are available after synchronization recovers. |
| Trust and packaging | Passed. The guest enforced signed policy withdrawal, denied restart and cleaned up BPF handles. Local offline identity issuance, renewal, revocation and downgrade denial passed. Signed install, upgrade and rollback used distinct binaries. Isolated Debian package tests passed signature, tamper, transaction and removal checks. A host needrestart hook could not touch its host marker during the unprivileged package regression. |

A 63.41-second local synthetic mixed transport run retired all 600 unique records with 11 retries and two duplicate retries. The combined fixture used 11% of one CPU and peaked at 15,744 KiB RSS. These are local loopback measurements. [Performance evidence](../../PERFORMANCE.md)

The recovery fixture checks staging inputs before creating the guest service account. The new restart mode is independent of the unchanged requirement for 36,000 launches under a single invocation. Host logs for the 07:35:40 UTC stall remain unavailable from the guest and NUC. Full outage continuity, sustained representative workloads, broader telemetry and the [host-controlled power interruption](linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) remain open. The acceptance criteria and watchdog thresholds were preserved.

## 2026-12-24 • Native regression and continuity attempt

The accepted estimate stays at **70.00% (14.00/20)**. For commit `5c87d48`, local `make test build-lab` passed, including Go tests, vet and all three builds. The transferred binaries passed SHA-256 verification in the disposable Ubuntu VirtualBox guest on kernel 6.8.0-155-generic. The scoped context regression matched the UTS inode and reconciled 78 submissions with zero kernel discards and zero reservation failures. The optional TCP flow verifier and independent checks of all new namespace fields are still pending.

The first delivery attempt had an incorrect artifact directory layout. The stage was corrected and its temporary account and empty directories were removed. The short mixed run then missed the startup heartbeat and exited before its workload. The independent guest sampler measured gaps of up to 3.555 seconds in that run.

The standalone continuity run started at 06:53:57 UTC. At 07:35:40 UTC, systemd reported a 25-second watchdog timeout, the guest kernel reported CPU 2 stuck for 52 seconds, and the independent sampler observed a 54.765-second gap. The workload logged 8,693 completed launches before it detected a changed service invocation. The replacement found 9,306 pending records occupying 8,159,905 ciphertext bytes. The receiver stayed offline, with zero durable acknowledgments and zero retirements. The fixture exited 1 at 07:35:47 UTC and removed its temporary service. Backlog survival across the restart was observed. Complete capture and replay remain unverified.

Correlate the guest failure with the matching VirtualBox log and host sleep, scheduling, and storage events around 07:35:40 UTC. The guest timestamps do not establish what triggered the stall on the host. Keep the existing watchdog and continuity criteria. Once the guest is stable, run the short mixed replay before retrying the 36,000-launch outage and catch-up. Sudden power interruption remains an independent VM-host exercise. [Guest procedure](linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise)

## 2026-12-24 • Build-only implementation

**The accepted score remains 70.00% (14.00/20).** This increment has no new acceptance test results. Clang BPF generation, offline one-job compilation, and diff whitespace review completed locally. Unit, guest, security regression and performance exercises were deferred. The VM was not contacted and no sensors were attached.

| Milestones | Implementation | Open acceptance |
| --- | --- | --- |
| 5 Network | Scoped active-open TCP transitions use socket cookie and open time, with attribution to the original process | Native IPv4/IPv6, asynchronous transitions, refusal, capture loss and reboot scope. Passive flows and complete lifetime coverage remain open. |
| 8 Kernel, 10 Namespace | Explicit durable module and namespace switches. Context adds optional cgroup, PID-for-children, and current/child time namespaces. | Validate all new identifiers and replay. User namespace, clone coverage and container discovery remain open. Run module regressions only on the authorized guest. |
| 12 Normalization, 14 Accounting | Schema 0.19 and extended namespace ABI, shared ring counters for recognized flow tracking failures | Hostile-input and backward compatibility regression, map saturation, exact durable replay and clean-drain reconciliation |
| 15 Spool, 18 Transport | Block replay until a directory sync succeeds after uncertain publication or removal. Jitter temporary transport retries. | Crash boundary, ext4 directory-sync failure, sudden power interruption and sustained workload acceptance. External trust and ingestion interfaces are tracked separately. |
| 19 Service | Wire three new capture flags through exact cgroup checks and supervisor readiness | Signed service startup with the expanded profile combination, scope rejection, restart and cleanup |

The remaining milestones retain the prior evidence and gates. Asynchronous file I/O correlation, direct reparent events, broader credential and IPC coverage, runtime-backed container discovery, deployment and minimum-privilege closure are still open. The [exit checklist](linux-layer1-exit-checklist.md) identifies the evidence needed to close them.

Embedded eBPF object SHA-256 `b868c5f3b0bce4efb2f01ca03b52c9fa0b6019dfe1262fd81057c9f3cd9b0e85`. Local build SHA-256 values follow.

| Binary | SHA-256 |
| --- | --- |
| helios-agent | `eeb859792c2fd015dcf7f55816513c8b11749ab2c53415ecc7f8d49666f620af` |
| helios-labspool | `23746b10846ac970ca6074bfdeb179c3fa2d2d82fccdc6d3bfebff612874690a` |
| helios-labrelease | `42437b9c7fcccb35c3fe1e0ba67303e9ffa3ade1af43763e25a2e3579139d41c` |


## 2026-12-23 • Ubuntu -155 native acceptance

**70.00% audited.** The network and IPC milestones advance from 0.50 to 0.75 each. Native tests matched IPv4 and IPv6 UDP results, TCP lifecycle and transfer observations, UNIX and FIFO activity, a System V shared-memory ID and a conventional D-Bus connection request. Scope, field accuracy and teardown were checked. Complete network flow correlation, richer IPC outcomes and broader environments remain open. The other milestone scores retain their preceding weights. The updated total is 14.00 out of 20.

Fresh evidence covers controlled exec and lifecycle observations, exact durable replay, short outage and receiver restart, kernel module removal, service boot and crash recovery, ext4 exhaustion, encrypted key replacement, signed policy withdrawal and private package changes. The first native runs exposed verifier, UDP send and file close coverage defects and a hidden spool staging entry in the delivery fixture. All four were corrected and rerun. The two-hour continuity trial failed before replay after a missed heartbeat changed the service invocation. The last receipt showed 3,544 records pending, with an unknown capture tail. Sudden power-loss needs the VirtualBox host. [Test evidence, measurements and limits](linux-acceptance-2026-12-23.md)


## 2026-12-22 • Service follow-up after 1b505ef

The accepted estimate at this checkpoint was **67.50%**. [Implementation, exact limits and build hashes](linux-service-followup.md). Generated the BPF bindings and compiled the three Linux binaries offline. Python package transactions and systemd templates have source-only status. Testing was explicitly deferred. No guest access, service changes or new benchmark evidence.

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

[Build hashes, operational details and limits](linux-service-implementation.md). Generated the new BPF bindings and compiled the agent, spool helper and release launcher offline as the regular user. This includes the previous retained-history work. No tests, VM connection, installation or privileged runtime actions this increment. Earlier test results apply only to their original builds.

| Milestones | Implementation delta | Remaining gate |
| --- | --- | --- |
| 1–3 | Prior lifecycle history included in build | Regression, PID reuse, reparent and gap semantics |
| 4–10 | Optional scoped file, internet and UNIX socket, credential, mapping and namespace hooks | Native outcomes and losses, asynchronous I/O, flow correlation, group membership, broader kernel and IPC activity, container attribution |
| 11–14 | Profile selection, 0.17 validation, per-PID scheduling and loss receipts | Dynamic degradation, migration corpus, starvation and counter reconciliation |
| 15–16 | Offline key changes, pressure and delivery health | Interrupted rotation, crash, filesystem recovery and sustained workloads |
| 17–18 | Foreground authorization monitoring, local CSR maintenance and signed receiver CA updates | Protected floors, issuer changes, managed renewal and denial exercises |
| 19–20 | Inactive maintenance units, optional delivery override and signed release catalogue | Least privilege, reboot, catalogue rollback, package lifecycle and recovery |

At that checkpoint, supervised configuration revocation and independent privilege separation remained open. External issuer approval, trust distribution and a receiver that durably deduplicates before acknowledgment require separate interfaces. No production Layer 2 service was added.


**2026-12-17 · HELIOS lab · 67.50% estimated completion · Linux Layer 1 acceptance remains open.**

The audit covers the original 20 milestones, the [product and engineering requirements](../../REQUIREMENTS.md), and their [test gates](../../TEST_PLAN.md). The source baseline was `2a48098`. The controlled host was Ubuntu 24.04.5 amd64, Linux 6.8.0-151-generic, systemd 255, two CPU cores. Native testing used fresh, checksum-verified builds in private temporary roots. The final native run also verified lab spool SHA-256 `0c78e77ffad0c0216da7808eac7705186760dac500fe7523093ff45cd183dca9` and release helper SHA-256 `3b89ce427b32a307e5d22957e2875c04a00f12327e310981e16b2a9c3db98339`. The telemetry agent SHA-256 was `d0e8b24c597a32be3844d744ab01d2ce2dd6c699ce9c41f1c1f8212c44cf8b2d`. No kernel module was loaded or unloaded. No installed or enabled system service was added.

For the estimate, each milestone has equal weight. A score of 1 means the explicitly scoped gate passed, 0.75 means a substantial verified implementation has acceptance gaps, 0.50 means a bounded subset passed, and 0.25 means preflight or simulated verification only. A score of 0 would mean absent. The sum is 13.50 out of 20. The prior estimate was 13.25 out of 20. This is a planning estimate, with no implication about production or platform certification.

## Historical milestone matrix and open requirements • 2026-12-17

| # | Milestone / score | Verified evidence | Incomplete, pending or unsupported |
| --- | --- | --- | --- |
| 1 | Process execution · **1.00** | C tracepoint, CO-RE, bpf2go, cilium/ebpf, ring buffer and bounded JSON. Default and detail profiles each matched 27 successes and 20 negative controls across both CPUs. Dynamic filename, event-time parent, PID, real credentials, comm, identity, timestamps, source and explicit omission were exercised. Original T1–T9 evidence and a fresh regression are available. [Exec evidence](linux-exec-m1.md) | Passed for original M1 scope on one boot. Failed exec telemetry is intentionally excluded. No pre-attachment history or stable resolved filesystem path. Other kernels remain pending. |
| 2 | Process creation and termination · **0.75** | Raw fork and last-thread exit, 16 controlled records across six processes. Normal exit codes and a SIGKILL matched wait results. Fork-only, failed exec, succeeded exec with an application failure, ordinary multithreaded exit and leader-first exit passed. Independently excluded two thread TIDs. Shared ring saturation recovered. [Lifecycle evidence](linux-lifecycle.md) | Internal exit prototype requires per-kernel approval. Ordinary clone, a restricted PID namespace and two additional signals passed on the guest. Remaining clone and termination variants, reliable container attribution and history through collection gaps are open. |
| 3 | Ancestry and stable process identity · **0.75** | Two processes, five lifecycle observations and two independently witnessed parent edges. Reparenting changed the parent key with the child's identity unchanged. Creation, exec and exit correlated within the same boot. [Ancestry evidence](linux-ancestry.md) | No standalone reparent event or durable ancestry reconstruction. Native verification of PID reuse, restricted PID views, namespace lifecycle and history through loss or restart remains open. |
| 4 | File activity · **0.75** | The open-only profile passed with three opens and four negative controls. Optional scalar reads and writes passed with one controlled read, one controlled write, nine negative controls and zero observed loss. Access, filesystem identity and the cgroup at hook return were checked. [File evidence](linux-files.md) | Rename, unlink, vectored and asynchronous I/O, paths, metadata mutations, failed operations, lifetime and reuse remain open or outside the current profile. |
| 5 | Network activity · **0.50** | Two successful synchronous TCP stream connections in a temporary network namespace, IPv4 and IPv6. Three negative controls covered failures, datagrams and out-of-scope activity. [Network evidence](linux-network.md) | Nonblocking outcomes, failed attempts, server bind/listen/accept, UDP, flow lifecycle, address rewriting and broader deployment shapes remain uncovered. |
| 6 | Credential and privilege · **0.50** | Two scoped credential commits verified against independent UID/GID and capability snapshots. Two negative controls passed. [Credential evidence](linux-credentials.md) | Saved and filesystem IDs, groups, ambient capabilities, temporary overrides, privilege-related configuration and enclosing syscall outcomes are missing or out of scope. User-namespace translation has no native coverage. |
| 7 | Memory-related security telemetry · **0.50** | Two successful protection requests and three negative controls. Length, requested flags and scope observed without addresses or contents. [Memory evidence](linux-memory.md) | Mapping and allocation changes, actual per-page protections, cross-process memory access and other memory activity remain open. |
| 8 | Kernel activity · **0.50** | The approved VirtualBox guest matched one module formation event and one teardown event for the reviewed fixture. The driver independently checked initialization and disappearance. The collector reconciled and verified BPF cleanup. [Kernel evidence](linux-kernel-activity.md) | Broader kernel activity and module initialization-result telemetry remain open. No permanent custom module is required. |
| 9 | IPC · **0.50** | Three successful AF_UNIX socketpair variants and opt-in successful anonymous pipe creation. A failed pipe user copy, a failing socketpair call and out-of-scope controls passed. [IPC evidence](linux-ipc-namespace.md) | Named and connected UNIX sockets, named pipes, shared memory, signal/queue IPC, D-Bus and transfer results remain uncovered. No payload logging. |
| 10 | Namespace and container · **0.50** | UTS and opt-in network namespace creation matched independently read namespace inodes from a combined unshare. Failed and out-of-scope calls were excluded. [UTS evidence](linux-ipc-namespace.md) | Other namespace types, setns, clone-based transitions and container identity or lifecycle attribution are absent. Namespace-wide and orchestrator-native validation remain open. |
| 11 | Common sensor interfaces · **0.50** | Shared Go sensor and collector contracts exercised through the Linux CLI. Native readiness publishes attached capabilities and startup failures surface stages. [Shared contract](delivery.md) | Dynamic capability changes and degraded behavior need broader tests. Windows ETW and macOS Endpoint Security implementation and native verification remain future work. |
| 12 | Event normalization · **0.75** | Portable 0.2 schema, per-source versioning, explicit missing fields, maximum line size, decoder and validators. Current controlled native events validate. [Event contract](../architecture/events.md) | Independent backward/forward fixture corpus, migrations, native cross-platform conformance and broad hostile-input fuzzing remain pending. |
| 13 | Bounded event queues · **0.75** | FIFO and abandonment unit tests. Optional 64-line maximum, bounded lines, timed flush and drain. Native depth-8 run produced four records and a heartbeat. [Delivery evidence](delivery.md) | Live durable exec pressure reached the fixed quota and retained the prior backlog. Mixed-profile fairness, concurrent downstream delivery and representative end-to-end pressure remain open. |
| 14 | Event loss measurement · **0.75** | Exec saturation recorded 55 hits, 39 reservation failures and 16 writes. Lifecycle recorded 34 hits, 17 reservation failures and 17 writes. Fresh recovery observed. Broken output and injected loader/counter faults validated shutdown and explicit unresolved state. | Clean drain accounts for observed rows. Pre-entry, pre-attach, post-detach, crash and unknown loss cannot be counted fully. Clean durable exec, a stopped full spool and unknown crash tails have separate receipts. CPU hotplug and remote acknowledgment reconciliation remain pending. |
| 15 | Persistent offline buffering · **0.75** | Encrypted spool playback, auth, retention and replay controls passed. The disposable guest hit real ENOSPC on a separate 12 MiB ext4 loop image. It reopened cleanly and delivered both authenticated records after retry. An independent image retained committed records over an actual guest reboot. [Offline spool](offline-spool.md) | Live exec handoff and authenticated replay after process crash and actual guest reboot passed. Offline spool key rotation passed process interruption and replay after restart. Sudden power interruption, persistent filesystem corruption, managed rotation and sustained mixed-profile durable handoff remain open. |
| 16 | Lifecycle and health · **0.75** | Native output shutdown and cleanup, periodic health, signed artifact supervision with readiness, stale-heartbeat deadline, bounded retry and terminal reconciliation. Positive transient systemd run and two bounded restart attempts after capability denial. | Transient systemd service recovered a main-process crash. A separate stale-heartbeat fixture verified supervised shutdown. Independent stale/dead unit alerting, restart after heartbeat loss, structured persistent degraded diagnostics remain pending. Automatic recovery across a guest reboot passed. |
| 17 | Secure configuration · **0.75** | Signed endpoint-bound startup policy, expiry, sequence floor, signature and audit scopes. Native valid startup and denied older revision. [Trust evidence](lab-trust.md) | Offline endpoint provisioning now checks the operator-authorized URI, pending key, issuer and expiry. A durable externally protected floor, configuration rotation/revocation, stale-clock recovery and interrupted configuration update remain open. |
| 18 | Transport and secure communication · **0.75** | TLS 1.3 loopback mutual authentication, exact acknowledged event ID/digest, peer URI, signed full CRL and sequence-floor denial. Leaf renewal and certificate/CRL expiry were exercised. | The client can create a persistent pending key and CSR, validate an offline operator-issued certificate, rotate to a new key, and use the activated identity for managed loopback delivery. External deployment, automatic issuance/renewal, persisted CRL floor, endpoint-client revocation, CA rollout, receiver deduplication/fairness and hostile network validation remain open. |
| 19 | Linux service management · **0.75** | Installed and enabled the actual signed unit with a dedicated non-root user in the VirtualBox guest. Two invocations reconciled before reboot and two after automatic boot startup. The witnesses counted 16 threads with empty runtime capability sets in both boots. Watchdog and main-process crash restart passed the transient guest fixture. Removal checked four live BPF IDs and their absence after stop. | The separate durable unit ran beyond the old bounded window, then recovered from a main-process crash and from a guest reboot. Strict-minimum startup privilege proof, service updates across targets and package-manager integration remain open. |
| 20 | Installation and diagnostics · **0.75** | Private staging with build checksums and permission-aware diagnostics. A signed initial install, sequence-advancing upgrade and separately authorized rollback were exercised in a disposable directory. Tamper and stale/replayed authorization denied. | The current lab upgrade exercised different collector binaries, interrupted-stage recovery, tamper denial and signed rollback. Filesystem power-loss recovery, native package-manager integration, supported target removal, signed catalogue, release signing-key operations and audited distribution remain open. |

## Requirements and security disposition

| Gate | Disposition |
| --- | --- |
| L1–L5 | Passed within the original exec M1 lab scope. Shutdown and fault injection covered verifier, ring-reader, attach and counter snapshot failures. No residual BPF IDs in those four failure tests. Broken stdout, stderr and full pipes exited nonzero in under 0.34 seconds. |
| L6 | Original M1 full-duration benchmark passed its synthetic scope. Current-artifact short benchmark measured **+1.800 percentage points** mean workload host CPU and **27,009,024 bytes** peak collector RSS with 60 verified launches and no observed loss. Pair three was noisy. One new 90-second active exec/lifecycle arm wrote 364 records without observed loss. Two mixed-profile synthetic pairs ran on the NUC. Representative deployment load and tail-latency targets remain open. [Full measurements](../../PERFORMANCE.md) |
| L7–L8 | Linux shared contracts and bounded delivery exercised. Dynamic degraded scopes, cross-platform contracts and full outage/durability matrix remain open. |
| L9 | Manual roots, server identity binding, revocation snapshot, signed startup and signed release policy verified in a lab. Offline endpoint CSR enrollment, key rotation, local issuer signing and atomic numbered revocation publication passed. Managed trust distribution, client revocation, clock rollback recovery, tenant isolation and operator signing-key rotation remain open. |
| L10 | Sensor-by-sensor evidence and gaps listed above. Positive module formation and teardown were verified on the approved disposable guest. |
| L11–L12 | Private signed release and transient service exercised. Distinct-binary release upgrade, non-root transient collection and runtime capability clearing passed. Dedicated non-root boot startup, continuous exec collection and safe lab removal passed on the guest. Portable packaging, independent alerting and managed live replay remain open. |
| P1–P3 | Local portable contract, minimized collection and offline operation verified in part. Contract migration, fleet/tenant isolation, legal/retention controls and pilot authorization remain open. |
| P4, P8 | Optional AI, detection decision governance and enforcement gates remain future layers. |
| P5–P7 | Local reproducible staging, dependency scans and signed release activation contribute evidence. Independent review, deliverability under outages, custody and secure recovery, representative capacity and pre-pilot controls remain open. |

**Passed this audit.** Byte-for-byte regeneration of all seven checked-in eBPF objects and generated Go bindings, `make verify`, all Go tests with the race detector enabled, `go mod verify`, and fresh native exec, lifecycle, ancestry, credentials, memory, file, network, IPC/UTS, delivery and signed-configuration harnesses. Go vulnerability scanner v1.11.0, in binary mode, found zero known matches for the independently built agent, lab spool and release CLI. Windows amd64 and macOS arm64 shared packages also cross-built successfully. Native runtime support remains unverified. The scan covers the public Go advisory database available at run time. Dependency and secret review remains a release gate.

**Defect fixed.** The offline sender previously took one timestamp for the full replay. The regression delivered both records even after the second had expired. The sender now advances its expiration check using elapsed monotonic time and stops before offering an expired record. An already authorized send can finish and be acknowledged. The expired record remains pending for explicit retention cleanup. The regression now acknowledges one record and returns `ErrExpired` for the second.

**Security review.** Verified checks include default minimization, cgroup filtering, malformed record rejection, signed startup replay, bounded decoder and pipes, transient capabilities, scope-bound release signatures, release artifact digests, a separately signed rollback, filesystem path confinement and mTLS/CRL failure cases. Activation state and its sequence floor are trusted inside a caller-owned private lab directory. A privileged local adversary that can rewrite that directory can roll it back. The signed lab upgrade does not authorize OS paths or network service endpoints. The audited supervision path is synthetic, bounded and drops the raw event contents after validation. The stream is counted, with no durable collector-to-spool service integration.

**Blocked or unsupported.** Approved disposable VM and reviewed module test fixture were unavailable. Other operating systems, architectures and kernel versions have no native acceptance evidence. Air-gapped provisioning/revocation orchestration, continuously running unattended use, external transport, and commercial release remain unverified.

## Review gate

Keep Linux Layer 1 open. The next work stays within Layer 1 and should validate the unattended privilege boundary and failure recovery on a disposable target, exercise signed releases with different binaries and interruption, run sustained mixed-profile measurement and spool fault tests, and schedule the separately authorized module fixture. Review these acceptance gaps with the owner before any Layer 2 work.

## 2026-12-16 verification additions

- **Process lifecycle and ancestry.** The final-thread record uses the verified group exit status or the group leader fallback, with explicit absence on read failure. Schema 0.10 preserves normal code zero and distinguishes a terminating signal. The reader still accepts schema 0.3 and native v2 termination records. Six controlled processes, 16 lifecycle observations, two thread exclusions and shared-ring saturation passed. A second run verified five ancestry observations and two parent edges. Both minimal and detailed exec profiles retained 27 successes and 20 negative controls each. [Linux exit implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/exit.c)
- **File activity.** The cgroup-scoped opt-in uses vfs_read and vfs_write positive returns. Excludes paths, payloads, requested byte counts and offsets. File event schema 0.11. The old open-only ABI and output still passed. The opt-in run reconciled seven total records, including two file I/O controls, with zero observed loss. [Linux VFS scalar I/O implementation](https://github.com/torvalds/linux/blob/v6.8/fs/read_write.c)
- **Spool faults and release recovery.** A parent sent SIGKILL after a child durably acknowledged one record and created a partial stage. Reopen recovered exactly one partial file and preserved the acknowledged record. A separate test filled a 64 KiB tmpfs in a private mount namespace, saw real ENOSPC, released space, reopened and sent both records. An initial staged signed upgrade used prior agent `d0e8b24c597a32be3844d744ab01d2ce2dd6c699ce9c41f1c1f8212c44cf8b2d` and new agent `64737917c2d4ace2dd87a3a7922c744f99f407bd46a925114b2ad02d38c5e760`. Temporary systemd supervision reconciled five events and five heartbeats. The release unit suite also exercised resuming activation after final stage rename.
- **Endpoint identity and privileges.** An ephemeral operator CA signed the CSR generated by the actual CLI. Initial import and rotation passed after separate process launches. The CLI rejected a different trust domain. Go tests covered wrong issuer, wrong EKU, expiration, old reply replay, and preservation of the active identity after invalid rotation. The renewed identity authenticated to a live loopback peer and received the expected event acknowledgment. The native capability-drop test checked effective, permitted, inheritable and ambient sets plus no-new-privileges for every collector thread after readiness. The capability bounding set and UID are still established at launch. [Go X.509 CSR APIs](https://pkg.go.dev/crypto/x509#CreateCertificateRequest) and [Go all-thread syscall contract](https://pkg.go.dev/syscall#AllThreadsSyscall)
- **Isolated verification gates.** Module verification needs an explicitly authorized disposable Ubuntu amd64 VM with a stock boot and matching headers/BTF, a reviewed minimal lab module, an owner-approved signing/loading policy that preserves Secure Boot, tracefs, BPF permissions and independent cleanup checks. A separate disposable persistent filesystem or VM snapshot is needed for power interruption between file sync, rename and directory sync, plus reboot recovery. Persistent service acceptance needs a disposable systemd boot target with a provisioned non-root collector identity, explicit tracefs and namespace access, independently observed readiness and loss, service restart and reboot recovery. The NUC run involved no kernel module stimulus or persistent service deployment.

- **Namespace coverage.** On final agent `15cfeeb976e95aada17b1f970f551063c00db19601a8b21eddc648a82db6201a`, the combined UTS and network namespace call matched two independently checked procfs inodes. The opt-in profile reconciled five IPC/namespace observations and the original profile reconciled four. Neither profile observed a module lifecycle event. The final native suite also reran credentials, memory, IPv4/IPv6 connects, queue/health, signed startup, privilege clearing and injected BPF failures. [Linux unshare implementation](https://github.com/torvalds/linux/blob/v6.8/kernel/fork.c)


## Additional Layer 1 verification

- Native opt-in anonymous pipe creation uses a successful do_pipe2 return. A temporary cgroup and isolated loopback workload exercised a positive pipe call and a failing user copy. The default socketpair profile remains independent.
- A non-root transient systemd run verified the expected exec, counter heartbeats, seven threads with cleared runtime capability sets, 43 reconciled records and no residual BPF resources on the final agent. An earlier run checked eight threads and reconciled 20 records. The signed single-attempt service separately passed with explicit capability drop, install, upgrade and rollback. A staged systemd template passed offline validation with the built helper path substituted. Repeated bounded sessions have an explicit inter-session gap and only report counts. Boot activation, durable collection, continuous service operation and reboot recovery still require an isolated boot target.
- The spool killed-writer regression passed on ext4. The child acknowledged a synchronized record and left a partial stage before SIGKILL. Reopen preserved the committed record and reclaimed the stage. Sudden power interruption and recovery of a persistent guest disk remain separate requirements.
- Automated CSR issuance and renewal form an offline operator-authorized workflow. The authority validates the exact requested endpoint identity and proof of possession, writes signed numbered full CRLs, and supports locked atomic publication. Product-grade distribution, unattended scheduling and externally protected rollback state remain open.


- The mixed benchmark alternated two 60-second baseline and active pairs. It matched all 120 controlled process lifecycles and their file, network and IPC events and reconciled 2,100 total written records without observed loss. The paired host CPU delta averaged +0.587 percentage points and peak RSS was 54,599,680 bytes. Capture-to-reader latency reached 1.023 seconds in the first active arm. [Performance record](../../PERFORMANCE.md)
- The estimate remains 66.25% with the existing milestone weights. The new evidence improves several partial milestones while persistent boot operation, power-loss and reboot verification, authority lifecycle automation and representative performance gates remain open.

## Acceptance-driven increment

The [exit checklist](linux-layer1-exit-checklist.md) maps all 20 remaining predicates, isolated guest procedures and Layer 2 interface dependencies. Scoring and gate thresholds remain unchanged.

- The original one-second latency had no phase marker. The loader now attaches the host-wide exec hook after optional setup and retains the all-event histogram along with startup and running measurements. The same mixed workload reconciled 2,172 records with zero observed loss. The maximum fell to 138.363 ms across two synthetic pairs. Running tail spikes and representative workload acceptance remain open. [Performance retest](../../PERFORMANCE.md)
- The signed service recovered once after SIGKILL and then reconciled 16 records and two heartbeats after manager-delivered SIGTERM in the final run. The manager recorded a watchdog update after readiness. The template enabled and disabled offline in a temporary root. A read-only guest witness is ready for a separately authorized boot target. Continuous durable collection, boot verification and safe guest power interruption remain open.
- Endpoint-side offline revocation import consumed two signed snapshots across separate invocations, accepted an identical retry and rejected an older revision and an incorrect issuer without replacing the active state. Remote distribution, receiver enforcement and independently protected state remain separate gates.

## VirtualBox guest evidence

Strict-host-key SSH verified the dedicated VirtualBox guest and expected Ubuntu 24.04.5 / 6.8.0-151-generic pairing. The guest read kernel BTF and verified every embedded object. Runtime diagnostics classified tracepoint metadata access as denied. Passwordless guest sudo was not available and the unprivileged user/mount namespace fallback failed at uid_map. No snapshot was independently verified through the hypervisor host.

- Passed guest signed artifact install, distinct-binary upgrade, rejected tampering and old-release replay, interrupted staging recovery, signed rollback, and rollback-ticket replay denial. This fixture deliberately uses private artifacts and no service privileges.
- Passed offline systemd verification and enable/disable against a guest scratch root. Live service installation, boot, watchdog/restart and least-privilege verification on the new guest are pending.
- Passed guest enrollment, rotation, revocation, and authenticated import with rollback denial. Passed the ordinary encrypted spool recovery tests and SIGKILL checkpoint rehearsal on ext4 after the file sync, rename, and directory sync. The power interruption and isolated ext4 ENOSPC paths remain pending. Guest disk-full is intentionally skipped without a dedicated filesystem.
- Built the minimal module with matching kernel headers and verified guest-side module metadata and artifact checksums. The fixture was not loaded. Positive module telemetry and cleanup require the verified snapshot and an authorized, working guest sudo session. Broader privileged telemetry and performance measurements also remain pending.

The estimate remains 66.25%. See the [VirtualBox runbook](linux-virtualbox-acceptance.md) for host snapshot verification, the exact manual power-cut commands and phase-specific recovery criteria.

## Authorized privileged VirtualBox acceptance

Verified strict-host-key SSH, VirtualBox, Ubuntu 24.04.5 LTS, Linux 6.8.0-151-generic, and passwordless sudo. The owner confirmed the HELIOS-Before-Testing snapshot. All files used for root operations were checksum-verified from a guest root-owned stage.

- Signed install, upgrade between distinct binaries, tamper rejection, interrupted-stage recovery, signed rollback and replay denial passed. The transient signed supervisor witnessed a new watchdog timestamp after readiness, restarted once after SIGKILL, then gracefully stopped with a reconciled receipt. Capability denial exhausted two starts. The startup-failure suite verified cleanup after forced load, ring, attach and counter failures.
- The installed service start initially failed because fixture-created directory ancestry was not executable by the dedicated account under umask 077. The fixture now explicitly sets mode 0755 on every parent it creates and keeps state mode 0700. The corrected signed installation and boot witness passed. Two invocations reconciled on both the original and restarted boot, with 16 checked capability-free supervisor/collector threads in each. Removal independently checked four live BPF IDs, removed the instance and test account, and left unrelated BPF objects in place.
- The scoped minimal module produced one formation and one teardown event and was unloaded. The guest regression suite also passed exec minimization and detail, last-thread termination, reparenting, file opens, IPv4/IPv6 connections, credentials, memory, IPC, delivery health and signed startup. Deliberate ring saturation still reported explicit loss.
- The spool disk-full fixture hit kernel ENOSPC on a dedicated 12 MiB ext4 loop image in a private mount namespace. Committed data was preserved and both records delivered after space returned. Separately, the durable checkpoint survived an actual guest reboot and exactly two validated records were delivered after reopening. These are guest disk exhaustion and orderly reboot evidence. No hypervisor power cut was performed.

The estimate increased from 66.25% to 67.50% solely because milestone 8 moved from preflight-only to a positively witnessed bounded module-lifecycle subset. Outstanding criteria are unchanged. [Guest procedure](linux-virtualbox-acceptance.md)

The optional file I/O and combined UTS/network namespace controls also passed after reboot and service removal. Two paired 90-second synthetic guest runs at one process per two seconds reconciled 1,552 records without observed loss. Added guest CPU averaged 0.153 percentage points and the capture-to-reader maximum was 1.895 ms. The original one-second-slot baseline was rejected after a deadline miss. [Guest benchmark](../../PERFORMANCE.md)

## Continuous durable exec and offline spool rotation

The Ubuntu 24.04.5 guest on Linux 6.8.0-151-generic ran the checksum-verified durable service. The first service invocation remained active for 26.34 seconds. A main-process SIGKILL caused a manager restart with a distinct invocation. Authenticated replay returned 47 unique records across two sessions. After an authorized orderly guest reboot, the enabled service came up automatically, stayed active through the next 31.36-second observation window and authenticated 360 records, including all 47 pre-reboot identities. The final session reconciled 227 kernel submissions, collector writes and durable appends, with 55 heartbeats and zero observed loss on that session. The service witness sampled 16 capability-free application threads before reboot and 15 after. The injected crash still has an unknown tail.

Offline rekey passed an actual process interruption after the first replacement's directory sync. Both single-key readers rejected the mixed-key spool. The original key plus the replacement completed the interrupted rotation and left both original events replayable in order with the replacement key. An incorrect previous key failed before mutation and a second completed rotation did no work. Expiry still used the original record timestamp. The [VirtualBox host power-loss exercise](linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) remains pending. Live remote spool delivery requires the separately documented authenticated acknowledgment and backpressure contract. The unchanged milestone criteria keep the estimate at **67.50%**.

The durable guest benchmark independently matched 278 controlled execs in a 90.32-second active arm, reconciled 343 durable writes and released four witnessed BPF objects. The recorded guest CPU and whole-service cgroup peak are available in the [performance record](../../PERFORMANCE.md). The observed baseline and active launch counts differed and cannot establish paired overhead. The installed service's offline key replacement re-encrypted six records, rejected replay using the prior key, preserved all six event IDs and persisted two new records after restart with the replacement key.

A deterministic decoder mutation run checked 4,096 inputs, with 559 accepted and 3,537 rejected. The Go fuzz driver completed its seeds but made negligible mutation progress on this host. Broad fuzz coverage remains pending. A separate tamper regression rejected altered ciphertext before replay or rekey and verified that the failed rotation left an unrelated ciphertext unchanged.

The native capacity regression authenticated 4,096 records, including all 351 pre-existing IDs and the last available new append. Three subsequent appends remained unconfirmed and each invocation marked its tail unknown. systemd stopped retries at the configured start limit. The guest fixture was removed, and the performance run's exact four owned BPF IDs were absent after stop. The current audit combines these bounded lab results with the separately documented unsupported targets, external tests and future Layer 2 contracts.

The extended lifecycle witness ran ordinary clone and a child in a separate PID namespace. The child reported local PID 1 and PPID 0 while HELIOS reported its independently witnessed initial-namespace PID, correct parent, stable entity and exit code. SIGTERM and SIGUSR1 matched the process wait results. All ten controlled observations matched, and the session reconciled 16 writes with zero reported loss.

## Concurrent loopback delivery · 2026-12-17

The short acceptance run on the Ubuntu 24.04.5 VirtualBox guest used signed exec collection and the endpoint's encrypted spool. The local receiver authenticated the endpoint client certificate, accepted incoming loopback connections only, and committed the record and digest in a private SQLite database before returning an acknowledgment. It exited after one durable commit and before acknowledgment. On restart it returned the stored receipt when HELIOS retried the original bytes and rejected altered payloads under the same event ID with HTTP 409.

During the outage, the guest observed all 25 controlled execs and recorded 33 pending entries occupying 143,360 allocated bytes. When delivery resumed, the collector remained in the same invocation and matched 20 further controlled execs. It reconciled 58 kernel submissions through 58 new local appends. With the one record already queued, the endpoint made 65 send attempts, reported six unconfirmed attempts, and verified and durably retired all 59 accepted records. The receiver independently held 59 unique IDs and the queue ended empty. The test witnessed 15 runtime threads with empty capability sets. The service fixture was removed.

The configured lab profile supports 50,000 records plus a separately configured ciphertext byte limit and free-space reserve. Filesystem allocation is measured separately. The two-hour matched outage and backlog replay criteria, broader mixed-profile fairness, external trust distribution, supported deployment packaging, and hypervisor power interruption remain open. The overall estimate stays at **67.50%**. [Test procedure](linux-virtualbox-acceptance.md#concurrent-guest-delivery)

Race-detector regressions verified that an interrupted send survives spool close and reopen, while expired or endpoint-mismatched entries are retained and never transmitted. Shared transport and schema packages cross-built for Windows amd64 and macOS arm64. Native support remains unverified. The guest's short run passed. The separately started two-hour run was restarted after correcting the disk-use witness to avoid a race with the staging-file rename. No two-hour result is recorded yet.


### Interrupted guest soak and timing recovery

The previous two-hour attempt generated 12,000 controlled launches at its last checkpoint. At 06:32:30 UTC the guest service manager logged a five-second watchdog timeout and restarted the collector. The guest kernel logged a clock-readout interval of approximately 11.9 seconds at the same time. The logs establish the timing correlation. The underlying reason for the long interval remains unknown. The harness was subsequently stopped before reconnecting the receiver. A later attempt reused an artifact directory containing an old service-fixture manifest and failed during setup.

The soak now isolates install state for each invocation and checks collector identity during the outage. The optional VirtualBox test timing profile keeps the ordinary three-second supervisor deadline and permits one further three-second window only when the supervisor processed the deadline two to fifteen seconds late. That window requires fresh kernel-counter health. A normally scheduled supervisor still fails closed when the child stalls. The base setting and two-hour acceptance criteria are unchanged.


The checksum-verified Ubuntu VM regression ran from the same artifact directory while the old manifest remained there. It paused the test supervisor and collector for 12 seconds, observed the original invocation recover with one recorded health gap, and delivered 57 unique records with zero pending. It separately stopped just the collector, verified systemd created a new invocation, and observed a `heartbeat_missing` receipt with an explicit unknown tail. All four owned BPF IDs were cleaned up. Unprivileged tests, vet, one-job builds and focused race tests passed. The corrected two-hour outage trial is pending. The Layer 1 estimate remains **67.50%**.

### Second interrupted outage · 2026-12-17

Failed on guest unit `helios-delivery-soak-e06904af`. The guest kernel and service journal recorded a 39-second soft lockup and a 25-second watchdog timeout at 08:21:35 UTC. The restarted invocation reported 12,403 initial records, 129 persisted and 12,532 pending with zero receipts. This reconciles only the second invocation. There is no proof of complete capture across the interruption. The owner of the interrupted thread cannot establish the source of the delay. No credit added. The uninterrupted two-hour gate remains open at **67.50%** overall.

### One-hour diagnostic · 2026-12-17

Guest run 048b2685 passed 12,000 and completed 18,000 stimuli offline. Replay failed continuity and the live deadline. Three restarts coincided with 52.335, 61.766 and 35.873 second timing gaps. The final session left 310 records pending at teardown. The receiver was sampled at 18,706 unique records across three sessions before teardown, without full PID or offline ID reconciliation. The run included owner interaction with the VM. The earlier stalls cannot be attributed to a specific host action. No milestone credit.

### M18 · local revocation during replay

TestEndpointIdentityEnrollmentAndRotation exercised a live loopback client with imported endpoint CRLs. A request counter verified no HTTP request on denial. The durable launcher now exposes this optional profile. Native service validation, automated trust distribution, external rollback protection and CA rollover remain open. No score change.

### M17 · signed configuration restart checks

TestPersistentConfigFloor passed with repeated opens, an identical retry, an older revision, a conflicting same revision, a backward clock, an interrupted staging write, a corrupt checkpoint, unsafe directory permissions and a symlink. External protection, independent clock recovery, signing key rotation and native crash tests remain pending.

### M6 and M12 · credential coverage

Extended capture, schema 0.14, offline relocations, layout and legacy decoding passed local checks. The earlier native evidence covers the old credential profile. The updated guest witness, remaining credential categories, broader compatibility and fuzzing are pending. Estimate unchanged.

### M19–M20 · lab package transactions

The alternate-root Debian test passed reproducibility, detached signature, wrong-key and tamper checks plus version upgrade and purge. The system marker denial and limits are recorded in PROGRESS.md. No running systemd integration or signed repository claim. No score change.

### M18 · local renewal workflow

The Linux identity CLI integration passed initial enrollment, suppression of premature requests, due CSR generation, separate lab issuance, renewal and idempotent activation. Revoked renewal, wrong trust domain and CRL rollback were denied. The issuer and client remain separate. A trusted remote authorization service and delivery mechanism, scheduling and live credential replacement remain open.

### M5 · opt-in stream connect return values

The scoped profile can now preserve negative hook results, including refused and pending connections. Local ABI, schema, opt-in restriction and offline relocation tests passed. The guest test is prepared. Nonblocking completion, server activity, UDP and flow lifetime remain open. No score change.

### M13–M16 · durable mixed handoff

Added opt-in lifecycle and mixed cgroup delivery with an explicit type allowlist and service readiness checks. The local synthetic exercise matched 1,500 of 1,500 records after encrypted storage and reopen. Profile, race and Python witness tests passed. Full local build, test and vet passed. The guest mixed and sustained outage runs are deferred. No guest access or score increase for this change.

### Local regression evidence · 2026-12-17

M12 decoder fuzzing passed 84,966 executions in a 30-second bounded run. M13–M16 gained separate sensor and persistence timing with 1,500 measured synthetic appends and exact replay. M17–M18 identity checks and M20 artifact-only signed distinct-binary upgrade and rollback passed on the current build. Shared packages cross-compiled without native validation. These are local checks. No VM outage acceptance, production performance, fleet trust or package lifecycle credit was awarded. See PROGRESS.md and PERFORMANCE.md for details. The historical 20-row baseline remains at 13.50/20.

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

The short delivery race suite and vet passed. The 63.22-second synthetic loopback test stored and verified all 600 unique events across four profiles with 10 retries, two duplicate deliveries safely deduplicated, 600 retired and zero pending. See PERFORMANCE.md for the combined CPU and memory measurement. The rebuilt agent also passed the authority and artifact-only signed upgrade and rollback regressions. Two attempts to reach the authorized guest returned an SSH timeout followed by no route to host. Machine identity and sudo could not be verified. No guest changes or privileged NUC sensor operations were performed. Native guest workloads, full two-hour acceptance, scheduling fault attribution and the [VirtualBox power interruption test](linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) remain open. The local run adds evidence without closing the wider gates. Estimate remains 67.50%.

### M3 and M15 · implementation only, validation deferred by owner

Added optional bounded encrypted post-ack lifecycle history with a separate endpoint-specific key, retention counters, and offline history-lineage and history-parents queries. Parent comparison requires a matching session, process identity and PID. No compilation, tests, VM access or deployment in this increment. Existing acceptance evidence does not cover this code. No score change. Remaining gaps include live reparent event coverage, continuity across sessions, independent deletion while stopped, credential rotation and failure-path validation.
