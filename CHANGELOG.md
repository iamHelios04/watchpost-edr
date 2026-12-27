# Change history

## Unreleased • 2026-12-27

- Added opt-in encrypted activity history, bounded page navigation, an interruption indicator and read-only console review. Recorded guest replay and storage recovery results alongside the failed continuity diagnostic.

- Added a tenant-scoped Live logs view for bounded Linux lab sessions with verified test command labels, process ancestry, scoped file and TCP details, and explicit connection state.

- Redesigned the Watchpost console with a dark theme, selectable activity windows, collector health breakdown and mobile activity rows.

- Added exact hourly console activity counts, collector sample status and evidence metadata to the management dashboard.
- Added Linux canary release coordination, independent rollback, retirement, issuer key refresh, tenant admission limits, HEC destination binding, encrypted tenant recovery and private systemd service definitions.

- Added certificate-bound OIDC, certificate rotation, temporary support, approval-bound trust delivery, audit replication, HEC acknowledgments, record holds, isolated tenant backups and same-host standby recovery. Reduced observed relay tail latency near capacity.

- Added the Layer 8 private security console, scoped access, durable governance intake, health samples, evidence review, triage, policy review, metadata export and backup verification.
- Added live Linux task evidence, descendant correlation, signed registry bundles, a Codex app-server observer, authenticated local journaling and a mutual TLS relay.
- Added separate runtime and approval signers, supervised Linux worker receipts, lifecycle evidence checks and managed task review counts.
- Added offline Layer 7 review of signed task windows with file and connect scope verdicts, explicit attribution uncertainty and audited JSON exports.

## Unreleased • 2026-12-26

- Added audited manual investigation of scoped findings with linked timelines, original evidence and bounded process ancestry.
- Added offline endpoint baselines, behavioral anomaly findings, drift review and labeled comparison against Layer 3.
- Added scoped offline detection of process, credential, memory and network observations with reproducible evidence-linked findings.
- Added pinned manual LAN replay, encrypted-store verification and a native VM replay and restore fixture.
- Added signed private LAN delivery, certificate registry routing and authenticated encryption for receiver storage.
- Added a loopback Layer 2 ingestion lab with mutual TLS, bounded durable storage and repeatable event receipts.

## Unreleased • 2026-12-24

- Bound spool startup directory reads and verify the endpoint before the service resumes. Report interrupted service exits separately from startup timeouts and current health.
- Attempt diagnostic replay after an interrupted sustained outage and preserve the failed continuity result.
- Added optional active-open TCP state tracking and additional namespace identity to schema 0.19.
- Added durable module lifecycle, UTS/network namespace creation and TCP flow selection.
- Require a completed directory sync before replay after an uncertain spool directory update. Randomize bounded reconnect delays.


## Unreleased • 2026-12-22

- Added optional schema 0.18 evidence, signed workload labels, supervised policy withdrawal and collector restrictions.
- Added endpoint issuer recovery, timeline queries, exact byte retirement, storage retries, stopped-history maintenance and isolated signed package transactions. [Build-only status](docs/development/linux-service-followup.md).

- Added opt-in object telemetry, bounded process scheduling, per-type durability receipts and service pressure reporting.
- Added endpoint maintenance, signed receiver trust and release catalogues, offline store key rotation and signed foreground policy cancellation. [Build evidence and constraints](docs/development/linux-service-implementation.md). Runtime checks deferred.

## Unreleased • 2026-12-16

- Wired the signed Linux exec supervisor to an encrypted persistent spool through a dedicated non-root systemd unit. Added durable receipts and verified guest crash, reboot and retained record identity.

- Added opt-in anonymous-pipe creation observations and a bounded process, file, network and IPC benchmark.
- Added offline endpoint issuance and numbered revocation publication. Verified a non-root transient collector and staged a boot-startable observation unit template.

- Added last-thread exit status and cgroup-scoped file read, file write and network namespace observations with versioned schemas.
- Added operator-issued offline endpoint enrollment and key rotation, post-attachment capability clearing and interrupted signed release recovery.
- Verified different-binary release activation, process crash and isolated ENOSPC recovery, and a bounded lifecycle performance run.


- Audited all 20 Linux Layer 1 milestones and reran native telemetry, loss and shutdown tests.
- Added signed private lab activation, upgrade and authorization-bound rollback. Verified bounded collection in a transient systemd service.
- Added optional managed loopback peer verification with URI identity and full CRL policy. Fixed expiration checks during slow offline replay.

- Added signed startup, authenticated loopback replay, read-only diagnostics and a private lab staging target.

- Added a standalone encrypted offline lab spool with bounded storage and explicit replay acknowledgment.

- Added the shared collector contract, optional bounded output queue and opt-in live health snapshots.

- Added cgroup-scoped IPC socketpair and UTS namespace observations. Added scoped module lifecycle hooks with positive runtime verification pending an approved disposable Ubuntu VM.

- Added cgroup-scoped successful Linux memory protection requests with lengths and requested flags.

- Added scoped real/effective UID, GID and capability changes at the Linux credential commit boundary.

- Added optional cgroup-scoped IPv4 and IPv6 stream connect telemetry and verified it in a temporary network namespace.

- Added a separately enabled, cgroup-v2-scoped regular-file open profile. Verified cgroup isolation, filesystem identity, access modes and shared-ring delivery.

- Added stable parent process keys for opted-in exec and creation. Verified an event-time parent change without changing the child's process identity.

- Added optional process creation and last-thread termination profiles, versioned independently from existing exec output. Verified thread exclusion, cross-event process identity, shared ring loss and cleanup.

- Added the Linux amd64 successful exec laboratory sensor, the portable 0.2 JSON schema, a default minimized profile and explicit opt-in process details.
- Added bounded output, audit lifecycle, per-CPU reservation loss and clean-drain accounting. Verified controlled execs on both CPUs, repeated execs, loss and cleanup on one Ubuntu boot.
- Pinned the Go and cilium/ebpf toolchain inputs and recorded [native verification](docs/development/linux-exec-m1.md).

## Design baseline • 2026-12-14

- Recorded initial Ubuntu lab inspection, commercial objectives, security boundaries and Layer 1 roadmap.
- Proposed sensor lifecycle, successful exec semantics, common event profile, compatibility gates and verification protocol.
- Reviewed all eight layers and the original 21 documents. Rechecked the non-root host and distinguished installed libraries from missing development tools.
- Proposed [minimum exec data](docs/adr/0004-first-observation.md) and [deployment boundaries](docs/adr/0005-deployment.md). Clarified platform semantics, schema evolution, expiry, backlog recovery and commercial gates.
- Aligned performance units, terminal accounting, privacy and cancellation checks with the [revised test plan](TEST_PLAN.md).
- Recorded the [owner's tracepoint format](docs/development/environment.md#owner-verified-tracepoint), offline BTF and ring evidence, cached dependency estimates and a separate [sandbox investigation](docs/development/codex-sandbox.md). Clarified runtime lookup, dynamic filename handling, parent semantics and the [M1 review sequence](ROADMAP.md#m1-implementation-sequence-for-review).
- Documentation only. No installable artifact or supported platform.

- Added optional concurrent mutually authenticated loopback delivery, durable receipt accounting and configurable spool limits. Verified receiver outage, lost acknowledgment, deduplication and continued exec collection in a disposable guest.

- Added a one-hour diagnostic to the guest delivery test, recorded scheduling gaps and prevented catch-up bursts after long guest delays.

- Added per-send client revocation checks for managed Linux lab delivery and verified same-client revocation with local mutual TLS.

- Added optional signed configuration checkpoints, extended Linux credential records and a no-attach CO-RE relocation test.

- Added a reproducible private Debian lab package and non-root signature and package transaction regression.

- Added the opt-in network return profile and local due-renewal command.

- Added mixed durable collection options with readiness, endpoint, session, type and cgroup checks. Added the local replay test and prepared the guest mixed delivery fixture.

- Added optional capture-to-sync and append-to-sync latency histograms to durable supervision.

- Added offline authenticated recovery into a separate spool and retained ancestry queries.

- Added opt-in scoped Linux syscall return observations (0.16), including signed configuration, durable supervision and a guest smoke fixture.
- Added an independent, unprivileged durable-unit heartbeat check and inactive systemd timer to lab packages.
- Added signed configuration key delegation, rotation and suspension with persistent revision checks and bounded sequence ranges.
- Extended clone and termination controls and added minimal execution identity to opt-in durable ancestry collection.
- Added mixed encrypted queue and mutual-TLS outage regression with synchronized receiver storage, incorrect receipt handling and duplicate reconciliation.
- Added an opt-in encrypted history for acknowledged process observations and offline ancestry and parent-change queries. Validation deferred.

## 2026-12-23 • Native validation

- Fixed D-Bus probe verification, IPv4 and IPv6 UDP send coverage and ordinary regular-file close observation on Ubuntu -155. Added native telemetry, service withdrawal and signed package regression fixtures. Corrected the outage fixture to count published records and reconcile authenticated pending shutdown records.
