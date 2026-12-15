# ADR 0004 · Minimum data and bounded output for the first observation

**Proposed for owner review • 2026-12-14.** Refines [ADR 0002](0002-exec.md) and [ADR 0003](0003-events.md). If accepted, supersedes earlier expectations of an optional live filename test or target type relocation in the first experiment. The original proposals remain available.

## Problem

The initial profile listed parent, credentials, task name, filename and calibrated UTC without a minimum collection point or a safe output contract. Names can disclose secrets. Parent attribution and time conversion need independent evidence. A stalled output descriptor can prevent cancellation.

## Choice

Use a [fixed native record](../architecture/linux-exec.md) with host TGID and monotonic capture time. No native strings or kernel structure reads. Attach only to successful exec. Add receipt time, session and event identity, build provenance and explicit field statuses in Go. Start with two dedicated, bounded local pipes under an approved harness and prove cancellation, short writes, broken pipes and loss accounting.

## Alternatives and consequences

Richer observations would make an individual event more useful but require more authorizations and validation. The proposed event demonstrates collection and delivery mechanics. It cannot identify the executable, establish lineage or detect threats by itself. Keep fixtures for optional fields. Require a separate collection decision and live tests before enabling any. A dedicated harness makes deadlines testable and limits the first experiment's operating modes. Revisit supported sinks and privilege separation before service operation.
