# 0009 • Optional Linux service controls

Status is implemented for development and awaiting validation. Extends 0007 and 0008.

Keep default collection and service networking unchanged. Require explicit scoped hook groups, protected policy floors and separate trust directories for rotating delivery. Separate release signing, rollback and receiver authorization keys. Use the existing encrypted store lock for offline key changes. Report pressure without waiting on storage during the watchdog heartbeat.

This limits automatic privilege and collection expansion. Extra reads, locking and per-connection trust checks can slow replay. An unavailable authority can exhaust local capacity. A shared service UID still allows access to private service state. Stronger isolation, protected rollback state and representative throughput remain open. See the [implementation record](../development/linux-service-implementation.md).

### 2026-12-22 • Service follow-up

The [follow-up](../development/linux-service-followup.md) retains explicit selection for evidence, signed durable policy, workload labels, maintenance and collector restrictions. Preserve already accepted delivery bytes across retries. Stop on policy withdrawal or uncertain storage state. Runtime approval remains pending.
