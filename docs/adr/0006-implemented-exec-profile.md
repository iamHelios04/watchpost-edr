# ADR 0006 · Linux exec implementation and opt-in process details

**Accepted for the owner-authorized Layer 1 lab scope · 2026-12-15.** Refines [ADR 0002](0002-exec.md), [ADR 0003](0003-events.md) and supersedes the exclusively minimal implementation plan in [ADR 0004](0004-first-observation.md). ADR 0004 remains the basis for default minimization and dedicated local output.

The scheduler tracepoint observes successful image replacement. Keep one native program, ring and event type for that observation. Resolve the event ID at attach. Use kernel BTF and CO-RE for context and task fields, and validate the live filename locator shape before enabling it. Keep payload reads disabled by default through the immutable BPF object configuration. Both modes use the same generated Linux amd64 object and versioned ABI.

An explicit detail flag enables host-wide task comm, the tracepoint filename, the event-time real parent's host TGID and the task's real credentials. Stable process correlation in this profile uses an opaque digest of the provisioned endpoint UUID, boot UUID, host TGID and task start boottime. Linux preserves that start time when a non-leader exec takes over the leader's PID. The host TGID and event ID retain different meanings. Parent lifetime correlation is still deferred. [Linux exec implementation](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c#L1057-L1081)

Omit unsafe or unavailable data and report field status. Omit over-limit filenames in full. Keep raw argument and environment bytes outside the collector. Require separate local pipes with finite writes and terminal accounting. The format is [0.2](../architecture/events.md). Readers can accept the previous minimal draft and skip bounded additive fields.

The filename and task reads use GPL-only helpers. The original Linux sensor C source declares GPL-2.0-only and the kernel object declares GPL compatibility. User-space terms and full distribution obligations remain subject to ownership and release review. Record [third-party inputs](../../THIRD_PARTY_NOTICES.md).

Revisit this profile when privilege separation, CPU hotplug, broader kernel support, sequence continuity through reboot or ancestry across process events becomes a requirement.
