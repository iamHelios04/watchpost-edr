# Security policy

HELIOS is a private design-stage project with no supported releases. The only proposed initial deployment is a time-limited, owner-authorized Linux lab session. No customer data, autonomous response, background service, networking or production deployment.

## Operating rules

- Separate unprivileged builds and tests from the narrow approved loader operation. Verify the exact artifact, source revision or source digest, privileges, scope, duration, cleanup and destination before a native run. No persistent capability grants, security bypass, root development session or boot changes.
- Assume host-wide collection can observe unrelated processes. Use an isolated lab with synthetic names. Use the [minimum M1 profile](docs/architecture/events.md). Do not collect task names, paths, credentials, command arguments, environment, secrets, file contents or payloads. Even TGID and timing can disclose activity. Avoid shared terminals, shell transcripts and uncontrolled log capture. Use dedicated local pipes with restricted consumers. Require separate, bounded diagnostics. Check both destinations before attaching. No raw persistence by default. Agree retention and deletion for sanitized evidence.
- Validate configuration and records. Reject invalid sizes, versions and semantics before allocation or emission. Bound buffers and diagnostics. Surface data loss, access denial and partial failure. Never log raw records on error.
- Pin reviewed sources and checksums. Review third-party notices, secrets, static analysis, vulnerabilities and generated objects before packaging. No bespoke cryptography or unverified update channel.
- Preserve administrator visibility and recovery. Stop the experiment if scope or resource limits are exceeded. Detach, confirm cleanup, report uncertain loss and preserve only approved diagnostic evidence.

## Before crossing a trust boundary

- Before an authorized lab run document operator, exact artifact digest and object provenance, preflight access, approved duration and workload, data scope, destination, stop conditions and cleanup witness. No user-selectable object or arbitrary privileged path. Account for inherited descriptors, crash dumps and diagnostic capture. If isolation or bounded output cannot be demonstrated, leave the run blocked.
- Before unattended use review whether the loader can release privileges or hand off only the minimum handles to a restricted worker. Test denied and revoked access, invalid peers, malicious inputs, service restart, operator recovery and safe removal. Keep secrets out of arguments, logs and crash reports.
- Before storage or transport define key custody, encryption, rotation, tenant and regional boundaries, role separation, access audit, retention, lawful holds, deletion and restore tests. Include offline expiry, revocation delay, support access and tenant offboarding in the [deployment review](docs/adr/0005-deployment.md).
- Before release require artifact provenance, dependency inventory, protected signing authority, staged rollout and tested recovery. Reconcile rollback recovery with rollback protection using an explicitly authorized signed recovery version. Use [NIST SSDF](https://csrc.nist.gov/pubs/sp/800/218/final) as a review reference.

## Reporting and remediation

No public vulnerability mailbox or response SLA exists. Report privately to the project owner through an established secure channel. If unavailable, arrange one before sending sensitive details. Include affected revision, environment, impact, minimal sanitized reproduction and mitigation. Never include production credentials or raw customer logs.

The owner records and restricts the report, assesses severity and affected versions, contains exposure, coordinates a fix and regression test, verifies remediation and plans disclosure. Before pilots establish a monitored contact, patch ownership, escalation process, supported-version policy, signed advisory and incident response procedure. Review [threats](THREAT_MODEL.md) whenever a trust boundary changes.
