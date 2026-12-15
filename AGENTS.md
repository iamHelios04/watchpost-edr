# HELIOS working agreement

Build one commercially viable endpoint security product with a shared Go core, native sensors and eventual enterprise intelligence and AI governance. Keep the repository private.

## Resume every session

- Read this file, ARCHITECTURE.md, REQUIREMENTS.md, ROADMAP.md, PROGRESS.md and relevant records under docs/adr/. Check Git status and local changes before editing. Identify the earliest unmet gate. Preserve user work.
- Use documentation as project memory. Explain the proposed change, trade-offs, risks and observable results. Teach the mechanism briefly. Check official sources for platform details and record uncertainties.

## Current boundary

- Layer 1 only. Initial plan awaits owner review. No dependency installation or eBPF implementation before approval. After approval, verify successful Linux exec through a ring buffer and cilium/ebpf first. Stay audit-only. Defer file and network collection until that milestone passes. No AI, backend, installers, billing, enforcement or other OS implementations now.
- Obtain explicit approval for installs or upgrades, privileged operations including BPF tests, destructive actions, security or system changes, major architecture changes, enforcement testing and external publication or deployment. Never run Codex as root, weaken protections, push automatically or expose secrets, telemetry or private source.
- Two slow CPU cores, about 8 GiB RAM, limited cooling. Prefer CLI, one build job, small synthetic cases and bounded runs. Monitor CPU, memory and disk. Inform the owner before large workloads. Avoid background services and bulky tooling.

## Quality rules

- Small, idiomatic Go packages with checked errors, cancellation, bounded concurrency, structured diagnostics and deterministic cleanup. Isolate native dependencies with build constraints. Use fixed-width, initialized C records, bounded verifier-safe accesses, checked helper results and tested C/Go layouts.
- Minimize data, use least privilege, validate untrusted input and count loss. Never fake missing fields, support or health. Review SECURITY.md, THREAT_MODEL.md and THIRD_PARTY_NOTICES.md before introducing data flows or dependencies.
- Build and test each increment using TEST_PLAN.md. Assert actual outcomes. Report passed, failed, blocked and pending checks separately. Measure as in PERFORMANCE.md. Record defects in KNOWN_LIMITATIONS.md.
- Update PROGRESS.md after significant work, plus requirements, coverage, compatibility, tests, measurements and CHANGELOG.md as applicable. Preserve decision history with superseding ADRs. Keep changes focused and review diffs. No release claims without evidence.
