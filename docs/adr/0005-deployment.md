# ADR 0005 · Deployment, isolation and recovery

**Proposed for owner review • 2026-12-14.** Future requirements only. No service, spool, policy engine or external connection in M1.

## Context and decision

A managed fleet and a disconnected site need the same event meaning and different trust arrangements. A mandatory cloud control plane would break offline operation. Separate product forks would drift. Keep one endpoint contract with explicit deployment configuration. Select transport, storage, replication and service boundaries from measured needs.

| Mode | Boundary and authority | Evidence before a pilot |
| --- | --- | --- |
| Hosted SaaS | Derive tenant and endpoint from authenticated enrollment. Scope data, keys, jobs, caches, retrieval, exports, support access, backups and quotas to that tenant and region | Reject forged context and cross-tenant reads and writes, restore one tenant in isolation, demonstrate fair service under overload and audited deletion |
| On-premises | Customer-controlled trust roots, service endpoints, storage, keys, upgrade windows and administrative roles. No mandatory vendor connection | Operate with vendor connectivity disabled. Rotate credentials, roll back an interrupted update safely and restore locally under customer control |
| Offline or air-gapped | Authorized standalone monitoring or a disconnected local control plane. Use locally verifiable signed policy and update bundles, controlled import and optional approved export. No mandatory licensing callback, external AI, DNS or cloud dependency | Disconnect through reboot and expiry. Reject stale bundles, replay and wrong scope. Exercise manual trust rotation, quota exhaustion, reconciliation on reconnect if applicable, and local recovery |

## Delivery contract for a future durable path

- Apply collection limits and redaction before storage. Define a durable acceptance point, encrypted spool, protected keys and per-class byte, age and retry ceilings. Test corruption and power loss. Bound disk use even when disconnected. When a limit is reached apply an explicit approved overflow policy and count every known loss. Surface unknown intervals separately.
- Assign event identity once. Retry with capped exponential backoff and jitter. A receiver validates schema, authenticated endpoint and tenant, commits evidence and deduplication state atomically or with equivalent recoverability, then acknowledges. Scope uniqueness to tenant, endpoint and event ID. Return the same result on identical retries. Reject conflicting content under the same key and audit it. Exclude receiver-added metadata from the comparison.
- Bound the replay horizon. Retain deduplication state through that horizon under the retention policy. Reject or quarantine older arrivals by explicit policy. Define behavior across re-enrollment, restore and key rotation before accepting replays. Verify lost acknowledgments, reordered and partial batches, permanent rejection and crash restart. Never promise exactly-once delivery or global ordering.
- Separate telemetry from administration. Authenticate and authorize each operation, including support access. Sign configuration and updates with scoped, separately controlled authority. Check version, audience, expiry and rollback state even on removable media. Define emergency trust recovery with audited approval. Offline revocation cannot be instantaneous. Set and test the maximum permitted stale interval. When validity is unknown or expires, stop affected collection or actions, surface a gap and continue only independently authorized monitoring.
- Decommission an endpoint by invalidating enrollment, disabling new delivery, closing pending evidence disposition and retiring keys. Test device replacement and tenant offboarding, including exports, retention holds, derived data and backup expiry.

## Capacity and trade-offs

Size by observed distributions and burst concurrency. Sustained incoming bytes per second equal the sum across cohorts of endpoint count × events per second × encoded bytes per event. Estimate local backlog from rate × outage duration, then include queue metadata, storage overhead and headroom. If sustained replay capacity does not exceed live input, catch-up cannot finish. Otherwise the lower bound on recovery time is backlog divided by excess capacity. Include ingestion, indexing, replication, retention, export and restore costs in sizing.

Before choosing deployment topology set per-mode limits and service objectives for tail latency, loss, recovery time, tolerable data loss and availability. Test a hot tenant, high-cardinality keys, slow storage, partial outages and synchronized reconnects. Reserve capacity for live traffic and health. Partition by validated access and load patterns. Keep metrics labels bounded. Never label by arbitrary filenames, raw PIDs or event IDs.

This adds operational and key management costs. Revisit when supported outage duration, residency, legal retention, fleet measurements or recovery tests conflict. References for future reviews include [OWASP tenant isolation](https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html), [TUF update threats](https://theupdateframework.github.io/specification/latest/) and [NIST contingency planning](https://csrc.nist.gov/pubs/sp/800/34/r1/final). No standards conformance is claimed.
