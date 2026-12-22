# Linux service development follow-up • 2026-12-22

Build evidence only, following 1b505ef. No guest access, tests, new dependencies, enabled units or host policy changes. The earlier [service design](linux-service-implementation.md) remains applicable except where extended below.

## Additional observations

The independent -evidence-cgroup selector, signed foreground evidence setting or -durable-evidence with -durable-mixed-cgroup enables ten probes together. Linux amd64 tracing support, compatible BTF and every selected attachment are required. No fallback to wider monitoring. The common binary record remains 72 bytes. Schema 0.18 adds these event types.

| Type | Meaning | Limits |
| --- | --- | --- |
| file.close_request | Regular file device and inode at filp_close entry | Does not establish final reference release |
| ipc.fifo_open | FIFO device and inode on entry | Neither path nor completion |
| kernel.bpf_check | BPF command at the security check | No program bytes or authorization verdict |
| ipc.shared_memory_check | System V segment ID at attach check | IDs are local to the IPC namespace and may be reused |
| memory.remote_request | Different target TGID and requested length at access_process_vm | No address, contents or transferred-byte claim |
| process.group_request | Target count and first four initial-namespace GIDs with explicit truncation | A requested change may fail |
| network.tcp_transfer | Positive tcp_sendmsg and tcp_recvmsg result, family, available ports and existing socket cookie | Correlate only within one host boot when cookie is present. No wire-byte or flow-completeness claim |
| ipc.system_bus_request | Exact match to the conventional system bus socket under /run or /var/run at UNIX connect entry | No address emitted, peer authentication, message or method inspection |
| process.parent_snapshot | Real parent and its boot-scoped key at leader do_exit entry | An additional sample, no exact reparent time or last-thread exit claim |

The controller counts changes and unavailable comparisons in a 4,096-entity window when durable ancestry is selected. It uses only ordered samples with the same process key. The offline history-timeline command accepts the same arguments as history-parents. It matches endpoint, PID and boot-scoped entity across retained sessions and marks boundaries and equal times. Historical gaps remain unknown.

Combining syscall results and evidence on the same cgroup also selects the extended syscall exit list in schema/events/syscall.go. That list includes asynchronous I/O setup, submission and wait operations, namespace and mount operations, memory, IPC and credential changes. No per-request completion inference. No change to the original selector alone. For review see the upstream [Linux syscall table](https://github.com/torvalds/linux/blob/v6.8/arch/x86/entry/syscalls/syscall_64.tbl), [group representation](https://github.com/torvalds/linux/blob/v6.8/include/linux/cred.h) and [D-Bus specification](https://dbus.freedesktop.org/doc/dbus-specification.html).

## Authorization and isolation

The [signed instance override](../../packaging/lab/signed-service.conf.example) is an inactive Debian layout example. Merge any delivery arguments before signing. Only the last ExecStart replacement takes effect. The operator owns all unit settings, keys, environmental inputs and floors. The service owns an independent mode 0700 policy checkpoint directory. Set HELIOS_SERVICE_MIN to a positive protected revision.

The ServicePolicy fields in internal/labconfig/service_linux.go use exact compact Go JSON. Arguments contain each expanded launcher argument in order, including options and the final supervise verb, excluding the executable. Keep secrets out of argv. The operator signs the ASCII domain HELIOS linux amd64 service v1, one NUL and the payload, using Ed25519. Use the existing payload and signature envelope with standard base64. Maximum validity is 31 days. Use a separate policy verification key from the release key. The lease pins revision, digest and endpoint. The launcher polls operator files and checkpoint every second. Invalidation requests cancellation. Delivery shares the supervisor cancellation and expiry. Service policy is optional for legacy installations and cannot protect an operator-controlled unit from removal of the entire override.

With a signed policy only, -container-id accepts a nonzero 64-character lowercase hex identifier. Also provide -container-boot and -container-cgroup-id for the authorized boot UUID and cgroup inode. The launcher compares the live binding at startup and on policy polls. It rejects collector-supplied workload labels and adds operator_signed_cgroup provenance and policy revision only to canonical, in-scope lines before persistence. The operator is responsible for the association. Runtime discovery, container start/stop events and detection of transient replacement between polls remain open.

Signed durable mode requires -seal-collector. After attachment and capability clearing, the collector applies an amd64 [seccomp filter](https://man7.org/linux/man-pages/man2/seccomp.2.html) across its threads before readiness. Failure blocks readiness. This restricts new opens, socket creation, execution, selected filesystem changes and process access while leaving existing descriptors usable. It is a denylist. It cannot isolate an already compromised loader or replace separate service identities. Check shutdown and counter reads on the guest.

## Offline recovery

- For short capacity failures the supervisor retries the same bytes and timestamp after 25, 50, 100, 200 and 400 ms. A full disk or exhausted quota must leave no published file or pending stage for the write to qualify. Unresolved persistence remains fatal and counted. A long outage can still fill the queue. Exact retirement rereads authenticated bytes and compares them to the accepted line under the store lock. A mismatch stops retirement. HeadEvent shares one validated decode with the sender.
- The inactive helios-prune-history@ timer requests maintenance every 15 minutes. The helper prunes only authenticated retained history and reports busy on lock contention. The [key recovery override](../../packaging/lab/recover-keys.conf.example) orders optional two-key rewrites before collection when operator-staged previous keys exist. Stage while stopped and retain both keys until validated. No autonomous key destruction.
- For an expired or revoked identity or issuer switch, stop delivery and identity timers. Use request-identity with the existing private store to obtain a fresh CSR. Have the new issuer approve the exact endpoint. Use import-revocations in a separate private directory for its full current CRL. Obtain a separate recovery signature over the ASCII domain HELIOS lab issuer transition v1, NUL and compact IssuerTransition JSON in internal/transport/recovery_linux.go. The prior leaf, replacement issuer and new leaf hashes are SHA-256 over DER, encoded in base64. Bind the URI, CRL minimum and at most one hour of validity. Supply the signed envelope via -transition-permit, raw operator key via -transition-key, and -identity-dir, -identity-uri, -identity-ca, -identity-min-crl, -revocations-dir and -tls-cert to helios-labspool transition-issuer. The new leaf must match the pending key. A recovery permit allows shorter validity. Update all protected paths, issuer, reply and CRL settings together before resuming. Retire the old identity at the issuer. The caller controls local pins and must protect them independently.

## Private package lifecycle

packaging/lab/transaction.py is source only. It refuses root. Use a dedicated caller-owned absolute mode 0700 BASE and BASE/root with an isolated dpkg database and no other packages. Never use the live OS root. Provision operator.pem, a unique ASCII root-id and transaction.json initialized to {"revision":0,"digest":"","state":"complete","installed":"absent"} once. Preserve the checkpoint and an external revision floor. Use only audited inert archives.

The arguments are BASE TICKET SIGNATURE --minimum REVISION with --archive FILE for installation, upgrade or rollback. The ticket is compact sorted-key ASCII JSON containing operation, from, to, revision, expires, sha256 and root_id. Use absent or a 0.0.N version, a positive increasing revision, Unix expiry seconds and exact lowercase archive SHA-256. Removal uses an empty digest. The detached Ed25519 signature covers HELIOS private dpkg transaction v1, NUL and the ticket bytes. The operator must explicitly authorize install, upgrade, rollback or remove. The tool copies and hashes the input in bounded chunks before invoking archive tools, records pending state before mutation and checks package status before completion. Retry interrupted changes with identical authorization during validity. A damaged database or expired pending authorization needs reviewed recovery. Package removal preserves external service data. This is distinct from production repository signing, host deployment and secure data erasure. Reference the [Ubuntu dpkg manual](https://manpages.ubuntu.com/manpages/noble/en/man1/dpkg.1.html).

## Local artifacts

Generated bpf2go bindings and compiled with offline make build-lab as the regular user, one build job. No run evidence for these hashes.

| Artifact | SHA-256 |
| --- | --- |
| objects_bpfel.o | dbda001ff534dbd10a105a80f31902f3b30e5a5e5dfb300a3cee00d828224297 |
| helios-agent | c0c3370a2b01e6bb4db26483457f6d5a9048203055b977ff98fc37b9a9fe3f55 |
| helios-labrelease | fb4ec49e40a8ef905bba705ca22ffea6f25f495f0b20f005a5961a69aad7957e |
| helios-labspool | d16bfd532520eaaf7db9b96a1260b9105a8705bb24f6c16457b9071379f35759 |
