# ADR 0001 · Shared core and native boundaries

**Proposed • 2026-12-14**

**Context and problem.** A single commercial product needs comparable evidence across operating systems with different semantics, privileges and delivery channels. Initial development runs on two slow cores.

**Alternatives.** Independent agents duplicate validation and policy work. A single uniform sensor hides platform-specific limitations. A full service stack slows early verification.

**Decision.** Keep one repository, Go core and versioned event contract. Use separate native adapters, artifacts and capability reports. Start with foreground Linux collection and local output. Defer persistence, transport and backend infrastructure.

**Consequences.** Shared tests cover validation and privacy. Native integration tests and packaging remain necessary. Local output lacks delivery guarantees. A minimal interface can evolve with evidence.

**Revisit** if native lifecycle, security isolation, callback deadlines or measured overhead require a separate process or a narrower interface. Preserve the shared event contract.
