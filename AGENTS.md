# HELIOS working agreement

Build one commercially viable endpoint security product with a shared Go core, native sensors and eventual enterprise intelligence and AI governance. Keep the repository private.

## Resume every session

- Read this file, ARCHITECTURE.md, REQUIREMENTS.md, ROADMAP.md, PROGRESS.md and relevant records under docs/adr/. Check Git status and local changes before editing. Identify the earliest unmet gate. Preserve user work.
- Use documentation as project memory. Explain the proposed change, trade-offs, risks and observable results. Teach the mechanism briefly. Check official sources for platform details and record uncertainties.

## Authorized Layer 1 workflow

- Work autonomously within the owner-authorized Layer 1 lab scope. Verify successful Linux exec through a ring buffer and cilium/ebpf before expanding through the roadmap. Keep collection audit-only. Continue through documented increments after each exit gate. Future product layers, enrollment infrastructure, AI, billing, deployment and enforcement remain outside this lab scope.
- Use the standing authorization for verified dependency installation, toolchain setup, ordinary edits and builds, narrowly privileged lab commands, loading and attaching project BPF, tests, measurements, defect fixes, security reviews, documentation and local commits. Run normal development as the regular development user. Use the minimum effective privileges for specific lab operations even in an elevated session. Honor the environment's explicit sandbox approvals. Preserve SSH, disk, boot and operating system protections. Obtain explicit authorization for destructive actions, major architecture changes, security policy changes, enforcement, external publication, pushes and deployment. Keep project source, raw telemetry and secrets private.
- Two slow CPU cores, about 8 GiB RAM, limited cooling. Prefer CLI, one build job, small synthetic cases and bounded runs. Monitor CPU, memory and disk. Inform the owner before large workloads. Avoid background services and bulky tooling.

## Quality rules

- Small, idiomatic Go packages with checked errors, cancellation, bounded concurrency, structured diagnostics and deterministic cleanup. Isolate native dependencies with build constraints. Use fixed-width, initialized C records, bounded verifier-safe accesses, checked helper results and tested C/Go layouts.
- Minimize data, use least privilege, validate untrusted input and count loss. Never fake missing fields, support or health. Review SECURITY.md, THREAT_MODEL.md and THIRD_PARTY_NOTICES.md before introducing data flows or dependencies.
- Build and test each increment using TEST_PLAN.md. Assert actual outcomes. Report passed, failed, blocked and pending checks separately. Measure as in PERFORMANCE.md. Record defects in KNOWN_LIMITATIONS.md.
- Update PROGRESS.md after significant work, plus requirements, coverage, compatibility, tests, measurements and CHANGELOG.md as applicable. Preserve decision history with superseding ADRs. Keep changes focused and review diffs. No release claims without evidence.
