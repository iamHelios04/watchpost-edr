# HELIOS architecture

**Layer 1 Linux laboratory implementation.** One private repository and one endpoint contract across future native builds. Layer 2 adds lab ingestion. Layer 3 adds offline rule evaluation. Layer 4 adds scoped historical comparison. Layer 6 adds manual, audited investigation. Layer 7 adds offline review of signed runtime tasks. Layer 5 AI remains deferred.

## Product boundaries

| Layer | Responsibility and interface |
| --- | --- |
| 1. Endpoint | Native sensors → shared Go validation, normalization, privacy and health → local output. Later bounded offline spool, authenticated transport, enrollment, signed configuration, approved deterministic local policy and updates |
| 2. Central infrastructure | Authenticate endpoint and tenant, validate schema, deduplicate, acknowledge durable ingestion and control retention. Separate inventory, certificates and policy administration from event storage |
| 3. Detection | Deterministic rules and correlation over identity, time and evidence. Preserve OS-specific semantics, rule version and uncertainty. Findings reference source events |
| 4. Behavioural intelligence | Compare lightweight models with deterministic baselines. Track datasets, poisoning risk, drift, precision, recall and latency. Mandatory events cannot be suppressed by a model |
| 5. LLM and retrieval | Provider-independent analysis of selected, authorized evidence. Keep original facts in structured storage. Cite evidence IDs and separate interpretations, hypotheses and unknowns. Support approved offline providers |
| 6. Investigation | Bounded, audited workflows with allowlisted read-only tools, timeouts and human approval for sensitive actions. No model shell, generic database access or autonomous destructive action |
| 7. AI runtime governance | Relate authenticated task context to observed process, file and network activity. Kernel observations alone cannot explain prompts. Deterministic local controls decide supported operations. No compliance guarantees |
| 8. Enterprise management | Tenant-scoped RBAC, inventory, investigation, support, deployment and audit APIs. Future versioned connector to OpenHomeSIEM after verifying its interface. No assumption of a local SIEM |

These are logical responsibilities. A layer need not become a separate service or a mandatory dependency of the next layer. Layer 8 authorizes administrative intent, Layer 2 authenticates delivery and Layer 1 checks scope, freshness and local capability before acting. Layer 3 can operate without Layers 4–7. Findings and derived evidence retain source IDs, processing version, tenant scope and uncertainty. Source observations never become instructions to the endpoint.

Forensics spans these layers. Retain authorized original observations with integrity, provenance, collection gaps and access audit. Store derived links and AI conclusions separately. Chain of custody requires documented procedures and validation.

## Detection path

On an offline registry snapshot, the receiver opens one tenant and endpoint partition, authenticates the source records and passes them to the portable detection package. Correlation uses stable process identities and session-scoped monotonic time. The output retains rule versions, triage priority, capture uncertainty and event references. [Layer 3 operating guide](docs/development/layer3-detection.md)

Layer 4 reuses Layer 3's authenticated snapshot reader. It learns process and network frequencies and robust peak destination counts from an operator-approved reference, then evaluates a later holdout. Dataset fingerprints, model version, evidence references, abstentions and an independent rule comparison accompany each report. [Behavioral model design and evaluation](docs/development/layer4-behavior.md)

## Manual investigation

Layer 6 reproduces one selected finding against authenticated evidence. It uses the existing lineage checks, scopes related events by process lifetime and records access before plaintext export. A static local HTML view and a JSON representation expose the same evidence. [Manual investigation scope and controls](docs/development/layer6-investigation.md)

## AI runtime governance

The offline Layer 7 evaluator verifies a signed runtime declaration bound to a tenant, endpoint, collector session and exact dataset. It joins signed task windows with stable process lifetimes, abstains on ambiguous assignments and evaluates observed file identities and connect peers against declared scope. Exports retain evidence digests and use the local access audit. [Runtime handoff and limits](docs/development/layer7-governance.md)

A second Layer 7 workflow uses separate approval and runtime keys. The signed supervisor receipt binds an approved task to one dedicated Linux worker. Managed reviews require a matching observed create, exec and exit and record both signing identities in the export audit.

[Live task review](docs/development/layer7-live.md) consumes a local sensor pipe and a signed supervisor start. Provisional root observations and descendant references remain distinct from completed task evidence. A cooperating Codex client can publish selected permission metadata to the same scoped journal.

## Private management console

Layer 8 uses a separate unprivileged loopback HTTPS process and SQLite store. Operator and relay certificates map to one tenant. Each relay also maps to one endpoint. Operator access requires a local passphrase or a pre-bound OIDC subject and an expiring certificate-bound session. The console consumes approved case exports, Layer 7 relay records and collector health samples. A reviewed endpoint and digest permit separate publication of a signed Layer 7 trust bundle. Relays verify signed bytes and stage them under an independent root and revision floor. A read-only tenant identity copies audit metadata to a separate authenticated history. The same-host standby shares one local database and takes the listener lock after exit. [Operating model](docs/development/layer8-console.md)

## Endpoint path

M1 uses a foreground C eBPF sensor at sched_process_exec. It submits a fixed record with capture time and host TGID. An opt-in lab profile adds bounded process details. Separate per-CPU counters cover delivery into the ring. A Linux Go adapter owns the reader, link, programs and maps and decodes the native record. The portable schema validates normalized identity, time, provenance and process fields. One event object per line goes to a dedicated local stdout pipe. A second local pipe on stderr carries structured health. See the [sensor implementation](docs/architecture/linux-exec.md).

- Linux target uses BTF and CO-RE where type access is required. Verify the installed tracepoint separately. No kernel module.
- Windows starts with an ETW consumer for a validated provider. Event Log is a separate optional source. Process creation, enumeration and successful Linux exec have separate meanings.
- macOS starts with Endpoint Security notifications. Network Extension requires an independent provider and approval. Keep future authorization decisions within platform deadlines.
- Build separate native artifacts with Go build constraints. Follow the [platform-specific boundaries](docs/architecture/platforms.md). Keep native types behind the [sensor contract](docs/architecture/sensor.md). See the [event model](docs/architecture/events.md) and [coverage registry](docs/architecture/coverage.md).

The [observed parent edge](docs/development/linux-ancestry.md) links detailed exec and creation to the parent process lifetime when verified. The [optional process lifecycle profile](docs/architecture/linux-lifecycle.md) adds distinct process creation and last-thread termination sources that share the existing bounded ring, Go reader and terminal accounting.

The [scoped file-open profile](docs/development/linux-files.md) collects file device, inode and access mode without file paths or contents. It shares the bounded reader and health accounting.

The [scoped stream connect profile](docs/development/linux-network.md) adds bounded address and port metadata from successful returns within its configured cgroup.

## Deployment and trust

Treat host-derived strings and incoming records as untrusted. Privileged collection is a narrow trust boundary. Start with a short-lived approved lab run. Evaluate a separate loader and restricted worker before unattended deployment. Do not expose control sockets in M1.

Future endpoints continue explicitly authorized local monitoring during outages. Only current, verified and in-scope policies may operate. On expiry or uncertain freshness, suspend affected actions and report degraded health. Never extend data collection authority implicitly. Bound spool bytes, age and retries. Use versioned protobuf over mutually authenticated gRPC as a candidate. Assign event IDs before persistence and reuse on retry. Acknowledge durable writes and deduplicate by authenticated tenant, endpoint and ID. A server derives tenant identity from enrollment. Reject expired, replayed, out-of-scope or unauthenticated commands. Keep update signing authority separate from ingestion. See [threat model](THREAT_MODEL.md).

Size initial ingestion from measured rates and recovery needs. A single service is a candidate for lab work. Keep control data separate from evidence. Design quotas, backpressure, failure isolation and recoverability before accepting traffic. Choose physical partitioning, replication and queues against availability, residency and load tests. See [deployment and recovery decisions](docs/adr/0005-deployment.md). Keep deployment, licensing and support functions outside the sensor ABI.

## Repository boundaries

Keep dependencies directed from wiring and adapters toward shared contracts. M1 targets Linux amd64. The first milestone shares schema validation. A general sensor interface can evolve when a second observation source supplies evidence.

| When needed | Location and boundary |
| --- | --- |
| First build | go.mod, go.sum when modules are resolved, Makefile for bounded generation and checks, cmd/agent for platform wiring, signals and exit status |
| Portable contract | internal/collector for the interface and capability reports, schema/events for types and validation, adjacent testdata for versioned fixtures |
| First observation | sensors/linux/ebpf for isolated C and layout definitions, sensors/linux/loader for generated bindings, embedded objects, decoding and lifecycle |
| First output | internal/agent for policy-independent processing and output. Go tests beside their packages, tests/integration for authorized native scenarios |
| Later | Add platform adapters, persistence and transport only with working increments. Avoid empty packages |

Decisions are recorded in [platform boundary](docs/adr/0001-platform.md), [Linux execution](docs/adr/0002-exec.md), [event representation](docs/adr/0003-events.md), [minimal M1 profile](docs/adr/0004-first-observation.md) and [deployment boundaries](docs/adr/0005-deployment.md) and [implemented exec profile](docs/adr/0006-implemented-exec-profile.md).

The Linux lab increments add optional managed loopback peer verification and a signed release path inside a private installation root. A bounded supervisor checks collection readiness, runtime heartbeats and terminal accounting while validating event lines. Production signing and unattended privilege separation remain separate gates. [Lab release and trust decision](docs/adr/0008-lab-release-trust.md)

The optional lab collector can clear per-thread Linux capabilities after successful attachment and before readiness. A signed transient unit exercised manager-driven crash restart. A private enrolment directory stages secret keys and accepts operator-issued certificates after verification against the pending key and configured endpoint URI. The long-lived production service, persistent loader boundary and fleet trust remain separate acceptance work. [Current Linux evidence](docs/development/linux-layer1-completion-audit.md)

The Linux lab durable unit runs a signed exec collector under the dedicated service account until the signed artifact expires or the manager stops it. The supervisor validates the endpoint and session before handing records through one bounded pipe to the encrypted local spool. It counts only completed file and directory synchronization as persisted. Storage refusal ends the session, preserves the existing backlog and reports an unconfirmed record plus an unknown remainder. The unit source key is provisioned by the operator through systemd credentials; a separate private state directory keeps records across restarts. Manual replay uses exclusive spool access. The optional loopback sender shares the open spool with the writer and releases the lock while waiting for an authenticated receipt. Unattended fleet delivery depends on the future ingestion interface. [Local persistence and evidence](docs/development/offline-spool.md)

Durable supervision defaults to execution only. The operator may separately select host-wide process creation and exit with -durable-lifecycle and a bounded activity set with -durable-mixed-cgroup helios-lab-<UUID>. The supervisor resolves the dedicated cgroup v2 inode, passes a fixed sensor argument list and requires the advertised readiness profiles in order. Each event must pass schema, endpoint, session and profile checks. The scoped activity records must also match the approved cgroup ID. The optional activity set includes file open/read/write, stream connect and return codes, credential transitions, memory protection, socketpairs and pipes. This service path awaits native guest verification.

### Independent service health

An optional systemd timer starts a separate dynamic user with an empty capability set. The checker polls a fixed set of [systemd properties](https://man7.org/linux/man-pages/man5/org.freedesktop.systemd1.5.html), limits the query to two seconds and 4096 bytes, and checks CLOCK_MONOTONIC against watchdog and activation timestamps. Only running returns success. Down, stale and unknown return failure and a structured journal message without unit inputs, paths or telemetry. Only the reviewed 5s and 25s watchdog budgets are recognized. A healthy service heartbeat alone cannot prove durable delivery. A paused VM also pauses this local observer. Future remote monitoring needs an independent receipt deadline and missing-host alert.

The [configuration authority](docs/development/lab-trust.md) and configuration sequence share a locked checkpoint. A separate operator root limits the delegated signing key by endpoint, platform, sequence and time. Managed launches require independently protected minimum revisions.

### Optional retained process relationships

The [local history](docs/development/offline-spool.md) uses a separate bounded encrypted directory for minimal process records after verified remote acknowledgment. The launcher supplies a distinct credential. The history key is derived with HMAC-SHA256 over a fixed purpose label and endpoint UUID. The sensor receives neither key. A single delivery worker owns history during collection. Offline ancestry queries take the exclusive directory lock. No cross-session relationship is inferred.

## 2026-12-22 • Linux development build

[ADR 0009](docs/adr/0009-linux-service-controls.md) describes optional scoped object events, per-PID scheduling, authenticated local trust updates and service reporting. Production enrollment and remote ingestion remain outside Layer 1.

### 2026-12-22 • Service follow-up

A signed durable session now binds the expanded launcher arguments to the endpoint. The supervisor adds operator-provided workload attribution after canonical validation and before encrypted persistence. The collector can restrict its own system calls after attachment. See [service follow-up](docs/development/linux-service-followup.md).

### Scoped observations and spool synchronization

Active-open TCP flow correlation retains a bounded map per attachment and attributes subsequent state transitions to the original cgroup and process. The event schema carries the socket cookie and opening timestamp. The spool gates readout on directory synchronization after uncertain local updates and authenticates the saved bytes before delivery. The receiver acknowledgment remains necessary before retirement. [Event contract](docs/architecture/events.md#linux-schema-019)

### Service interruption reporting

The durable launcher authenticates the backlog and checks every endpoint ID before resuming. It reports aggregate reopened records, bytes and recovered stages before starting the collector. The service template invokes the matching launcher's `report-service-stop` command after stop. This separate process clears its capabilities and emits a bounded failure category with unknown capture continuity for an unsuccessful service result. Its journal entry can survive a missed terminal receipt. A whole-machine outage can prevent either report. The checker exposes `prior_capture_unknown` when systemd reports automatic restarts, independently of current heartbeat freshness. [Systemd service result semantics](https://man7.org/linux/man-pages/man5/systemd.exec.5.html)

[Release coordination](docs/development/layer8-fleet.md) binds a reviewed ordered target list and release digests to one tenant. A single canary precedes bounded waves. The mTLS relay receives only its scoped plan digest. The local worker compares independently provisioned input and delegates installation to the existing Go verifier. Health is a separate report. Endpoint retirement retains evidence and permanently denies that console identity. Cold tenant recovery authenticates an encrypted snapshot before database access and excludes active credentials and assignments.
