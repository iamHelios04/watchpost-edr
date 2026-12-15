# Product and engineering requirements

Status is tracked in [progress](PROGRESS.md). Requirements describe intended behaviour. The owner approves scope changes. Numeric M1 budgets apply to the first controlled experiment. Later requirements apply only at their stated stage.

## First milestone M1

| ID | Requirement | Acceptance evidence |
| --- | --- | --- |
| L1 | Audit successful Linux image replacement only, using C eBPF, ring buffer and cilium/ebpf | T4–T6. Exactly one matching record for each controlled success, none for failed attempts or fork alone |
| L2 | Emit validated, versioned, bounded structured events with explicit missing fields and time semantics | T1–T3, T5–T6. Every complete event line validates against [draft 0.2](docs/architecture/events.md), including its limits and required statuses. No fabricated parent, path, identity or time |
| L3 | Respect local approval, least privilege and privacy. No network, enforcement, contents, arguments or environment | T2, T4, T6. No test secrets in either stream. Default collection excludes names, paths and credentials from the native record and output. Detailed collection requires explicit opt-in within the authorized isolated lab |
| L4 | Bound buffering, count loss and surface essential failures | T4, T7–T8. One bounded ring, no unbounded output queue. Reconcile every clean drain. Report unknown totals explicitly. Nonzero exit on fatal failures |
| L5 | Handle cancellation, partial startup and repeated shutdown | T4, T8. Exit within 5 seconds on lab signals, including blocked output. No residual attachment or owned resource leak |
| L6 | Demonstrate repeatability and record costs on one actual host | T9. Record a private baseline, active measurements, configuration and variance. No fleet extrapolation |

M1 requires all [T1–T9](TEST_PLAN.md), reviewed code and security implications, limitations, native evidence and no unresolved critical defect in claimed scope. A skipped gate remains open. Research targets are an added mean host CPU cost below 2 percentage points and peak collector RSS below 100 MB (100,000,000 bytes). Use the [measurement protocol](PERFORMANCE.md). Record misses and obtain a disposition before expansion. A synthetic run cannot establish representative fleet performance.

## Following Layer 1 increments

- **L7** Common core and adapters must declare capabilities and degraded health. Exercise API errors, OS-specific semantics and capability changes on native platforms. Never label an unsupported operation successful.
- **L8** Cap queues, retry budgets, batches, disk bytes and retention. Simulate disk full, corruption, disconnect, crash, reboot and replay. Reconcile accepted events with acknowledged, pending and explicitly lost events. Preserve identity across retries.
- **L9** Enroll unique endpoints. Verify mutual identity, expiry, rotation, revocation and authenticated policy origin. Test wrong tenant, replay, invalid configuration, interrupted update and rollback. Keep independently authorized monitoring working offline. Stop any flow whose permission expires. Test stale clocks, delayed revocation and controlled trust recovery.
- **L10** Expand telemetry by measured value. Register source, privacy, semantics, overhead and tests per event. Distinguish attempt, result and observation gaps. Never silently sample mandatory events. Investigate process lifecycle before file, network, credential, memory, kernel, IPC and container coverage.
- **L11** Package each supported OS and architecture independently. Test signed install, upgrade, recovery, diagnostics and removal on every supported target. Document required permissions and unsupported modes.
- **L12** Before unattended use, minimize loader privileges, review process separation, constrain native callbacks and resource handles, and verify bounded restart, degraded state reporting and operator recovery. A stopped or unreachable agent cannot self-attest health. Test stale heartbeat handling independently.

## Product constraints beyond M1

- **P1** Retain one versioned endpoint contract across native builds. Test backward reads and migrations with fixtures before format changes. Future ingestion isolates tenants, verifies source identity and supports evidence export to approved SIEM connectors.
- **P2** Preserve local operation for offline and air-gapped customers. Support individuals through enterprise fleets, on-premises, hosted SaaS, subscriptions, term or enterprise licensing, OEM sensors, managed detection, investigations, governance, integration and support. Keep entitlements and billing independent of evidence collection. No licensing implementation now.
- **P3** Minimize data and operate with explicit authorizations, retention rules and auditability. Validate scope boundaries, cross-tenant isolation, evidence integrity, backup and restoration before any pilot.
- **P4** Treat AI as optional analysis. Evaluate against deterministic baselines with protected datasets, false positives, missed detections, drift, latency and resource costs. Require evidence citations, constrained tools, hostile input tests and human approval for sensitive actions.
- **P5** Gate distribution on traceable ownership, third-party obligations, reproducible build records, compatibility, independent security assessment, documented support, vulnerability management and legal and privacy review. No unsupported detection, compliance, performance or scale guarantees.
- **P6** Before connecting endpoints define the [delivery and deployment contract](docs/adr/0005-deployment.md). Test durable acknowledgment, idempotency, conflicting duplicates, outage recovery, bounded replay, trust rotation, reconnect fairness and independently configured offline operation.
- **P7** Before a pilot set per-mode service objectives and capacity ceilings, including retention, acceptable data loss, time to recover, availability and tail latency. Run representative load and restore tests. Verify tenant-scoped administration, residency controls, reasoned deletion, audit access, support authorization and decommissioning. Record measured hosting and support costs.
- **P8** Before promoting a detection or governance decision require source coverage, data quality and gap handling, versioned rules or models, labeled evaluation, reproducible evidence links and false-positive review. Distinguish verified task attribution from correlation. Test abstention on missing context and denial of unauthorized tools. Enforcement requires separate approval and recovery evidence.
