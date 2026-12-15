# Production design review • 2026-12-14

**Recommendation — proceed to owner review of the first experiment.** The eight logical layers and commercial goals are coherent. The repository contains only proposals. It has no demonstrated collection, protection, performance, compatibility or delivery capability. No public release, pilot or deployment is justified.

Reviewed all 21 original Markdown files, including the three original decision records, against each other and a fresh [host inspection](../development/environment.md). Platform references are linked at the relevant decisions. This is a design and evidence review. No executable, benchmark, vulnerability assessment or legal clearance was available.

## Eight responsibilities

| Layer | Boundary to preserve | Production question and required evidence |
| --- | --- | --- |
| 1. Endpoint | Native source → typed observations, privacy and health → local output | Does one successful Linux exec produce one valid observation within the controlled scope? Require [T1–T9](../../TEST_PLAN.md) and direct loss evidence |
| 2. Central infrastructure | Authenticated identity → validation, durable acceptance and tenant retention | Can a replay, conflicting duplicate, wrong tenant or interrupted commit corrupt evidence? Verify isolation, acknowledgment, restore and expiry |
| 3. Detection | Versioned deterministic rules → findings linked to source events | Reproduce results on labeled positives, negatives, reordering and gaps. Record rule version and avoid inferring absence from missing coverage |
| 4. Behavioural intelligence | Measured features → scored signals with model and dataset provenance | Compare precision, recall, drift, poisoning resistance, cost and rollback with a deterministic baseline. Preserve mandatory events |
| 5. LLM and retrieval | Authorized evidence → cited interpretation | Verify tenant filters before retrieval, evidence references, abstention, provider isolation, deletion and operation with AI disabled |
| 6. Investigation | Authenticated analyst workflow → bounded, audited tool results | Test denied roles, hostile text, timeouts, per-case access and approval. No model-controlled shell or destructive action |
| 7. AI runtime governance | Authenticated task context + observations → attributed evidence and policy evaluation | Demonstrate identity binding, uncertainty and replay resistance. A process event cannot establish prompt or task intent. Local enforcement needs independent authorization |
| 8. Enterprise management | Tenant administration → authorized inventory, rollout, support and integration | Test role boundaries, delegated support, access logs, offboarding and recovery. Verify any OpenHomeSIEM interface and mapping before promising integration |

Layer numbers describe ownership. A small fleet can use inventory, administration and deterministic detection without deploying models. Keep immutable source observations distinct from mutable indexes, findings and interpretations within their authorized retention period.

## Findings and disposition

Priority describes when a decision is needed. A documentation correction only removes ambiguity. All runtime evidence remains outstanding.

| Priority | Finding and consequence | Proposed resolution and remaining gate |
| --- | --- | --- |
| Before build | Readable BTF and installed LLVM libraries were insufficient evidence of build readiness. Requiring kernel type relocations for every event would exclude viable targets | Record exact tools and header provenance. Test only dependencies of the final object. [Compatibility](../../COMPATIBILITY.md) still requires approved native proof |
| Before build | Optional identity and name fields lacked a minimum profile. Capturing them could disclose unrelated activity or imply ancestry | [ADR 0004](../adr/0004-first-observation.md) proposes TGID and capture time only in the payload. Owner decides on this scope. The experiment will not identify an executable |
| Before build | A shared schema without reader limits, mandatory statuses and migration cases invites ambiguous or incompatible data | [Draft 0.1](events.md) defines envelope, source-specific facts, omission rules and version behavior. Verify both reader directions and malformed data in T1–T3 |
| Before native use | A pipe can block shutdown or terminate the process. A failed normalization had no terminal accounting category | [Sensor design](linux-exec.md) limits writes, handles broken pipes and reconciles processing errors. T4, T7 and T8 must include forced failures |
| Before M1 exit | CPU percent and percentage points were mixed. Timing and PID matches can cross clock or namespace boundaries | [Measurement](../../PERFORMANCE.md) separates host and collector cost. Prove host scope, matching clocks and independent attribution or invalidate the trial |
| Before a second OS | ETW starts, rundown and exec notifications differ. Extension permissions and callback lifetimes cannot be abstracted away | Keep [separate adapters](platforms.md), per-source capability and loss reports, synthetic core tests and separate native suites. SDK access and signing remain unverified |
| Before unattended use | A privileged foreground process with local output has a large failure impact and cannot attest its own availability | Require isolation and recovery review, independent liveness, explicit privacy boundaries and tested removal under [L12](../../REQUIREMENTS.md) |
| Before connectivity | Retrying without durable deduplication and a replay horizon risks duplicates or unbounded storage. Last policy use could outlive its authority | [ADR 0005](../adr/0005-deployment.md) defines expiry, stale trust, receiver authority and outage tests. Set retention, recovery objectives and key custody per deployment |
| Before scale | A single ring and synchronous JSON sink can lose bursts. Fleet averages hide hot tenants, reconnection surges, expensive indexes and restore time | Measure saturation and tails first. Test quota fairness, backlog drain, cardinality, storage growth, replication costs and restore under load before selecting topology |

## Commercial scope and decisions still needed

[Product requirements P1–P8](../../REQUIREMENTS.md) retain individual and enterprise endpoints, SaaS, on-premises and isolated installations, subscriptions, term and enterprise arrangements, OEM sensors, managed detection, investigation, governance, support and integration. One private product can have several deployment profiles. Keep licensing separate from the sensor and preserve authorized offline operation. Pricing, contractual availability, support windows, region and retention requirements, ownership, third-party rights and unit economics require business evidence. No architecture alone validates viability.

No remaining contradiction was identified in the proposed M1 path under the minimal profile. Earlier proposals remain historical where a later proposal narrows an option. The next decision is whether to accept the [roadmap through priority 4c](../../ROADMAP.md), the minimal fields, controlled pipes and provisional budgets. Plan acceptance permits preparation of the exact toolchain request. It does not authorize installation, privileged execution, publication or expansion beyond the agreed scope.
