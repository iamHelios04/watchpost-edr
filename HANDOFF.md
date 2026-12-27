# Watchpost EDR handoff

**27 December 2026 · Private Linux lab · Audit only**

**Can we use it today?** Yes, for development, internal demonstrations and supervised testing on the authorized disposable Ubuntu VM. Keep existing endpoint protection in place. Customer deployment, unattended production monitoring, automated blocking and commercial release remain unapproved.

**Where we stopped.** The private GitHub code checkpoint is [`cd01632`](https://github.com/iamHelios04/watchpost-edr/commit/cd016326e81cf3ff95beaa6cb27778fe505b91a0). All 18 uploaded code snapshots matched their local Git trees. Earlier notes may use the original local commit IDs preserved on `archive/pre-github-df07a9c`. The [Linux Layer 1 audit](docs/development/linux-layer1-completion-audit.md) remains at **14 of 20 weighted points (70%)**. That score covers Linux endpoint acceptance only. There is no audited percentage for the whole product.

**Resume with the guest CPU stall.** At 16:24:22 UTC the guest reported a 21-second soft lockup on CPU 2. A separate timing check measured a 20.887-second gap. The service stop timed out and the live observer stopped. The cause remains unknown. We need VirtualBox host evidence before attributing the fault to the host, guest or collector.

## What you can use now

| Task | What was verified | Limit to remember |
| --- | --- | --- |
| [Inspect real VM events](docs/development/linux-live-view.md) | Process creation, execution, exit, observed ancestry, scoped file activity and TCP details in the browser. | The sample dashboard uses synthetic data. Live logs require a connected source. The 120-second sessions have gaps. General command arguments, file contents and environment variables are excluded. |
| [Review saved events](docs/development/linux-live-view.md#encrypted-history) | Reopened and authenticated 1,311 unique events across 14 pages. At 16:44:56 UTC the viewer reported 1,413 retained, nine reconciled sessions and a tenth in progress. | These are dated observations. Check current status separately. History is opt-in, bounded and searchable one page at a time. Earlier memory-only rows lost on interruption cannot be recovered. |
| [Exercise offline delivery](docs/development/offline-spool.md) | All 107 queued IDs reached the guest test receiver in a short mixed run. A separate restart preserved 32 encrypted records and delivered all 52 IDs queued before reconnect. Lost receipts and conflicting duplicates were handled. | The guest tests used a local receiver. [VM-to-server replay](docs/development/layer2-private-lan.md) used a manually submitted synthetic record. Unattended end-to-end delivery remains open. |
| [Test recovery](docs/development/linux-virtualbox-acceptance.md) | Controlled restart, orderly reboot, three process-kill checkpoints and disk exhaustion on tmpfs and ext4 have lab evidence. | A recovered queue tells us which saved records survived. Activity during capture gaps can remain unknown. Sudden power loss is unverified. |

**Three separate stores matter.** The endpoint spool holds pending deliveries. The receiver saves accepted events. The optional dashboard history saves observations from its own feed. A history row does not confirm central delivery. Retire a spool record only after verifying the receiver's receipt for the same ID and exact bytes.

A fresh clone provides source and documentation. Provision local identities and keys separately. Private evidence, databases, credentials, build artifacts and temporary SSH sockets stay outside Git. Keep the console private and use the [operator setup](docs/development/linux-live-view.md#operator-setup). The owner-only SSH view bypasses console roles and operator auditing. Use it only for the single-user lab.

## Next session in order

1. **Collect timing evidence first.** Compare the guest journal, service invocation and independent observer with the VirtualBox host's VM log, CPU scheduling, sleep and resume history around 16:24:22 UTC on 27 December. Preserve the failure evidence. Verify guest identity, kernel, pinned SSH host key, sudo, snapshot and artifact digests before new tests. Follow the [guest runbook](docs/development/linux-virtualbox-acceptance.md).
2. **Prove continuity on stable hardware.** Run the [delivery fixture](docs/development/linux-virtualbox-acceptance.md#concurrent-guest-delivery) alone. After the short diagnostic passes, run `--two-hours` at five launches per second for 36,000 controlled launches with the receiver offline. Allow additional catch-up time. Require the same collector invocation, independent launch evidence, continued capture during replay, verified receipts and reconciled pending, lost and unknown counts. Preserve watchdog limits. A restart fails continuity even if replay succeeds.
3. **Prove disk recovery separately.** Follow the [manual VirtualBox host steps](docs/development/linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise) only with explicit authorization, a confirmed snapshot and a dedicated disposable disk. Compare externally recorded checkpoints with authenticated records after restart. Keep disruptive tests off the development NUC.
4. **Prove persistent delivery to the main server.** Connect the signed non-root service to the authenticated private receiver. Test outages, service restarts, expiry, revocation, replay, conflicting duplicates, missing-host alerts and independent receiver recovery. Confirm the operator can trace the same event ID from capture to durable receipt and authorized review.

**Capacity constraint.** The [endpoint defaults](README.md#how-much-time-can-the-queue-cover) are 4,096 records and 16 MiB. The [private lab receiver](docs/development/layer2-private-lan.md) separately caps each endpoint at 4,096 records. The two-hour fixture uses its own test receiver. Before attempting comparable LAN volume, implement and verify bounded retention and duplicate protection through the replay window. Raising the endpoint byte limit alone cannot solve receiver capacity. One launch can produce several events.

## Remaining enterprise work

| Area | Required work and evidence |
| --- | --- |
| **1 · Linux sensors and service** | Use the [20-milestone checklist](docs/development/linux-layer1-exit-checklist.md) alongside the newer audit. Close PID reuse, reparenting and loss cases. Verify remaining file, network, credential, memory, kernel, IPC and container coverage. Exercise schema migration, degraded capabilities, queue fairness, policy rollback protection, loader isolation, signed package transitions and removal. Preserve the existing disposable guest module result. |
| **2 · Ingestion and trust** | Automate scoped enrollment, renewal, rotation and revocation distribution. Test stale clocks, compromised keys, tenant isolation, retention, reconnect fairness, independent health, protected backups and restore under load. |
| **3 and 4 · [Rules](docs/development/layer3-detection.md) and [behavior](docs/development/layer4-behavior.md)** | Five rules and three behavioral models run on snapshots. Validate continuous scoring and alert delivery, signed version changes and rollback. Measure missed detections, false alerts, drift and latency on representative labeled workloads. |
| **5 · Optional AI** | Deferred by owner choice. Keep core workflows usable without an AI provider. If enabled later, require scoped evidence, citations, hostile-input testing and human approval for sensitive actions. |
| **6 · [Investigations](docs/development/layer6-investigation.md)** | Extend manual evidence review with independently retained access logs, authorized export, custody checks and explicit handling of missing or stale evidence. |
| **7 · [AI task governance](docs/development/layer7-live.md)** | Validate actual interactive approvals, signer custody, revocation, child attribution and alert latency. A cooperating client supplies selected permissions. Kernel events alone cannot establish what a user authorized. |
| **8 · [Console](docs/development/layer8-operations.md) and [fleet](docs/development/layer8-fleet.md)** | Validate a supported serving stack, real identity provider, browser trust, SIEM interoperability, managed keys, tenant separation and multi-host failover. Run signed canary upgrades and rollback on actual services with independently observed version and health. |

## Before any customer pilot

- Agree supported platforms, retention, availability, acceptable loss, recovery time and latency targets. [Measure](PERFORMANCE.md) sustained mixed workloads, burst recovery, CPU, memory, disk, network and tenant fairness. Investigate earlier latency outliers. The initial CPU and memory research targets are not fleet guarantees.
- Complete independent [security](SECURITY.md), [threat model](THREAT_MODEL.md), privacy, data residency, licensing and [dependency](THIRD_PARTY_NOTICES.md) reviews. Verify reproducible signed builds, incident handling, vulnerability response, support access, offboarding and deletion including backups.
- Document deployment mode, operating costs, operator training, support ownership, pilot scope, rollback and stop criteria. Require a separate pilot decision. Obtain native compatibility evidence before claiming additional Linux targets, Windows or macOS support.
- Record each result in [PROGRESS.md](PROGRESS.md) and the relevant audit with build, environment, measured result, unresolved risks and evidence location. Retain failed and blocked results. Review [requirements](REQUIREMENTS.md), [test plan](TEST_PLAN.md) and [known limitations](KNOWN_LIMITATIONS.md) before changing any acceptance status.
