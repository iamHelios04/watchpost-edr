# ADR 0003 · Typed observations and versioned output

**Proposed • 2026-12-14**

**Problem.** Native binary layouts, investigative semantics and future transport evolve at different rates. Missing values can create false attribution.

**Alternatives.** Exporting raw ABI bytes binds consumers to kernel details. Direct adoption of OCSF or ECS warrants a field-level mapping first. Immediate protobuf transport adds a generator and backend decisions before the first event.

**Decision.** Separate a small native ABI, typed Go observation and [versioned JSON profile](../architecture/events.md). Use explicit field availability, capture and receipt clocks and independent event identity. Borrow classification concepts from OCSF and ECS. Preserve provenance and add export mappings at integration boundaries.

**Consequences.** JSON is inspectable over SSH and supports fixture tests. It adds CPU and output bytes. Mapping and compatibility tests become our responsibility. Local output has no durable acknowledgment.

**Revisit** before external consumers, a stable 1.0 schema or measured serialization pressure. Require migration fixtures and document any semantic loss before changing formats.
