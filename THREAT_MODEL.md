# Product threat model • initial review

Protect host availability, event accuracy, privacy, sensor integrity and build provenance. Future assets include keys, policies, evidence stores, tenant data and response authority. Assume a trusted lab administrator, approved build source and functioning kernel. Ordinary local workloads may be hostile. Kernel or administrator compromise can disable collection or falsify evidence. No tamper-proof guarantee.

## First trust boundaries

| Flow and threat | Required mitigation | Residual risk and verification |
| --- | --- | --- |
| Workload → hook. Crafted names, secrets and high exec rate | Minimize at collection, cap reads, zero padding, avoid arguments, nonblocking ring reservations and independent counters | PIDs and timing can identify activity. Opt-in detailed observation also exposes bounded filenames, comm and real credentials. Require isolation and restricted consumers. T2, T6, T7 |
| Native record → Go. Corrupt lengths, mismatched layouts or control characters | Check ABI and bounds, typed validation, JSON escaping and structured errors | A valid record does not prove an uncompromised source. T1–T3 |
| Loader → kernel. Excess access, malicious object, failed attach or abandoned resources | Review provenance, authorize least privilege for fixed objects, no arbitrary input paths or pins, unwind failures and test detach | Privileged code increases impact. Review separation before service mode. T4, T8 |
| Reader → output. Blocking, disclosure, log injection or disk exhaustion | Separate restricted pipes, privacy at source, finite writes, explicit broken-pipe handling and terminal status | Redirected stdout can persist beyond agent control. No durability or custody guarantee. T2, T7–T9 |
| Build inputs → privileged loader. Substituted object, stale generated code or implicit download | Approve sources separately, pin the generator, compare embedded digest to reviewed output, reject mismatches before load | Compiler and dependency trust remains. T1, T4 and release review |
| Time and process identifiers → analysis. PID reuse and clock shifts | Preserve clock domain, uncertainty and scope. Withhold unsupported joins | Missing lifecycle data prevents definitive ancestry. T3, T6 |

## Future gates before enabling each flow

| Risk | Design and adversarial test |
| --- | --- |
| Unauthorized enrollment, stolen keys, impersonation or replay | Scoped single-use enrollment, protected keys, mutual identity validation, rotation and revocation. Reject wrong peer, expired identity and replayed requests |
| Forged evidence, cross-tenant access or compromised endpoint | Derive tenant from authenticated identity, validate quotas and schema, isolate storage and queries, audit access, retain provenance. Test forged tenant IDs and poisoned observations |
| Invalid policies, commands or privilege escalation | Signed versioned scope, authorization, expiry, replay protection, deterministic capability checks, rollback and audited approval. Test stale and out-of-scope commands offline |
| Malicious dependencies or updates | Pin and review provenance, independent signing keys, verified manifests, staged rollout, protected rollback and interrupted-update recovery tests |
| Outages, tampering or resource exhaustion | Bounded spools, backoff, explicit health gaps, independent liveness checks and audited recovery. Exercise corruption, restart and full disks. Spool rekey requires both old and new key material while offline. A compromised service UID can affect owned queue state and running credentials |
| Hostile local IPC or stale extension after restart | Authenticate both peers, bound messages, negotiate compatible schemas, revoke old sessions and reject handle injection. Test crash loops and version mismatch |
| Offline stale trust or malicious removable media | Limit offline validity, verify signed scope and monotonic version state, audit import and recovery. Test clock reversal, expired keys and replayed updates |
| Evidence retention beyond authorization or support abuse | Least privilege with time-limited approval, tenant-scoped audit, key lifecycle and deletion across derived data and restored backups. Test offboarding and holds |
| Prompt injection, misleading retrieval, tool abuse and poisoning | Treat evidence as data, restrict retrieval by tenant, allowlist read-only tools, bound execution, require approvals and protect training baselines. Test hostile documents and denied access |

The first-flow controls have implementation and lab evidence in [progress](PROGRESS.md). Remaining mitigations are requirements pending implementation and verification. Reassess after new platforms, privileges, persistence, remote access or AI integration.

## Signed lab activation and managed peer checks

Signed release activation protects against unsigned changes, inconsistent digests and reusing an old authorization in an intact private root. The root owner and signing authority can still affect state. Disposable recovery checks cover invalid artifacts, active state preservation and a separately signed rollback. A managed loopback client rejects stale or revoked server identity at each new connection. The caller owns trust snapshots, sequence floors and time integrity. Privileged local tampering, CA compromise, external trust distribution and long-term custody retain independent acceptance gates. [Lab trust decision](docs/adr/0008-lab-release-trust.md)

The post-attachment privilege test retains BPF map, program and link handles under the original UID. No-new-privileges and cleared thread capability sets reduce further privilege acquisition and access. A compromised process can still read its current telemetry, close its own handles or affect resources allowed by its UID and handles. The signed release lock serializes recovery, and the separately provisioned private identity directory protects pending and active keys from other UIDs. Compromise of the directory owner, root or the issuing CA remains outside those controls. [Linux Layer 1 evidence](docs/development/linux-layer1-completion-audit.md)

### Retained process history

Parent relationships can reveal sensitive activity even without names or paths. Require explicit lab opt-in, independent credentials, a dedicated private directory and authorized deletion. Domain separation prevents ordinary queue records authenticating as history. The service account can access both datasets during operation. A full or damaged archive can stall delivery after remote acceptance and cause a duplicate retry. Keep history failure visible and do not discard pending delivery records to make room. A stopped service cannot enforce wall-clock deletion until the next maintenance opportunity.

## 2026-12-22 • Linux development build

An attacker with service UID access can deny delivery, restore old signed state or access local keys. Revision floors constrain replay only when protected independently. A removed and re-added CA lacks intervening local CRL history. A verifier-approved probe can still misclassify an internal operation. Reject incompatible prototypes and independently compare fields against controlled ground truth.

### 2026-12-22 • Service follow-up

Workload labels are assertions bound to a specific host boot and cgroup ID. A dishonest operator or transient scope change can cause misattribution. Socket cookies and shared memory IDs require context. Avoid treating a path match as peer identity. The private package transaction trusts the operator to approve inert bytes and the isolated database owner to preserve rollback state.

## Manual investigation exports

A local analyst with the receiver key can inspect private telemetry. The investigation command authenticates scoped records, reproduces the finding, escapes event text for HTML and synchronizes a private audit receipt before export. Evidence files remain under their existing store lock. Export files require independent access and retention controls. The local operator can modify audit files or copy reports. Attribution to a human requires separate identity and off-host audit infrastructure. [Operating boundaries](docs/development/layer6-investigation.md)

**Runtime task authority.** The analyst provisions the verification key independently of the observed task. Signed declarations bind decisions to one tenant, endpoint, session and snapshot. A compromised or inaccurate runtime authority can misdeclare identity, policy or concurrency. Missing and overlapping observed bindings yield unknown scope. Offline reports provide no enforcement, sensor continuity proof or enterprise key revocation.

Managed task review trusts a locally provisioned registry, the launch supervisor and its clock. An operator who can replace or roll back that registry, bypass the supervisor or select a legacy review can defeat organizational policy. Enforce independent key custody, a fresh registry and WP-MANAGED-1 at the administrative boundary. Scope checks cannot establish task intent or child delegation.

The live workflow trusts local sensor input, supervisor callbacks, the admin pin and revision floor. A privileged caller can substitute a pipe or weaken invocation settings. Journal MACs require an independent secret and external checkpoint to detect suffix rollback. The journal and audit contain plaintext metadata. Restrict scope, encrypt the volume and protect the remote receiver. Descendant observations cannot establish user intent or permission.

The console trusts local certificate enrollment, health forwarding and operator-approved case inputs. A compromised relay can fabricate reports for its own endpoint. A local database owner can alter records or audit history. Session access is certificate-bound and limited by server-side roles. Revocation must be reconciled after backup restore. Keep the lab listener on loopback and protect the state volume independently.

A compromised identity provider still needs the bound client certificate. A compromised relay may falsely report staging. The receiving supervisor must verify current trust independently. The local administrator can change data before archive collection, and loss of the independent checkpoint can hide truncation. Retained audit titles and ticket references may be sensitive. The standby shares the active host's failure domain.

The administrator controls plan and installer provisioning. Protect the reviewed local files and catalogue floor against replacement during installation. A dishonest relay can forge a verification report and a later session. A cancellation cannot recall already issued work. Clocks affect health and expiry. The four-request tenant cap applies after authentication. It does not reserve TLS slots, storage or CPU. The SSO JWKS origin becomes a trust root. A revoked signing key may remain cached for five minutes. Recovery requires independent key custody, generation tracking, protected plaintext staging and reconciliation of later changes.
