# Linux Layer 1 acceptance checklist

This checklist makes the remaining evidence in the [completion audit](linux-layer1-completion-audit.md) actionable. Closure requires the original evidence and explicit disposition of each open item. Linux laboratory evidence does not confer a production or cross-platform support claim.

| Milestone | Evidence still needed for closure |
| --- | --- |
| 1 Process exec | Original M1 lab scope passed. Repeat its native acceptance on every additional kernel claimed as supported. |
| 2 Process lifecycle | Ordinary clone, PID 1 in a child namespace, last-thread exit, SIGTERM and SIGUSR1 passed against independent process and wait evidence. Witness remaining clone and exit variants, container attribution and collection gaps across restart. |
| 3 Process ancestry | Independently witness PID reuse, restricted views and parent changes. Verify correlation across losses and restarts only where identity evidence survives. |
| 4 File activity | Witness rename, unlink, vectored and asynchronous I/O, mutation and object lifetime semantics. Define path privacy, device/inode reuse and failed operation behavior before claiming coverage. |
| 5 Network activity | Witness nonblocking and failed outcomes, bind/listen/accept, UDP and flow lifecycle. Distinguish original and rewritten addresses where the hook permits it. |
| 6 Credentials | Witness saved/filesystem IDs, group vectors, ambient capabilities, temporary overrides and user-namespace interpretation. Distinguish credential commit from enclosing syscall outcome. |
| 7 Memory | Witness mapping/unmapping, allocations and cross-process access across approved hook families. Define per-page semantics and redaction. |
| 8 Kernel | The disposable guest passed positive module lifecycle, bounded identity and BPF cleanup. Broader kernel sources and module negative cases remain open. |
| 9 IPC | Witness named and connected UNIX sockets, named pipes, common shared-memory and queue mechanisms, signal/transfer results and the declared D-Bus boundary. Exclude payloads. |
| 10 Namespaces | Witness remaining namespace types, setns, clone-based transitions, identity and container attribution independently from the workload. |
| 11 Common interfaces | Exercise dynamic capabilities and negative/degraded behavior. Cross-platform native adapters and conformance need their own targets. |
| 12 Normalization | Verify backward/forward fixtures, migration, hostile-input limits and native cross-platform conformance. |
| 13 Queues | The native full-spool test verified bounded backpressure, retained IDs, explicit unknown tails and finite manager retries. The short concurrent loopback outage and reconnect passed. Verify the longer outage and sustained mixed-profile fairness and explicit abandonment. |
| 14 Accounting | Reconcile submitted, read, persisted, delivered and dropped counts across outages. Verify hotplug and explicitly mark unknown crash and attachment intervals. |
| 15 Offline spool | Live exec handoff and authenticated replay passed on the guest after process crash and reboot. Offline spool key rotation passed interrupted-process recovery. The short loopback outage and durable delivery passed. Verify the two-hour outage, sudden power interruption, persistent corruption handling, managed rotation and sustained mixed-profile durable handoff. |
| 16 Lifecycle and health | Graceful stop and automatic recovery across guest boot passed. Verify independent stale/dead alerting and heartbeat-failure restart. Distinguish clean reconciliation, degraded loss and unknown intervals. |
| 17 Secure configuration | Verify an independently protected revision floor, clock rollback, policy replacement and revocation, including interruption and restart. |
| 18 Transport and trust | Verify authenticated delivery of fresh, signed revocation snapshots, persistent rollback protection, rejection of revoked clients by the receiver, expiry under outage, authority rotation and bounded replay. Offline local import is one verified part. |
| 19 Linux service | The lab guest passed dedicated non-root startup, capability clearing, boot startup and durable exec handoff. Verify strict-minimum launch privileges, authenticated remote delivery and service updates across supported targets. |
| 20 Installation | Verify package-manager integration, signed catalogue and key custody, interrupted install/upgrade/rollback on persistent disk, supported removal and distribution provenance. |

## Isolated service and filesystem experiments

Use a disposable Ubuntu amd64 guest, matching BTF and tracefs, a separate ext4 data image and an out-of-guest console/controller. Confirm guest identity, artifact checksums and an initial snapshot before starting. Use the staged service template and an independently provisioned dedicated account. On the first boot, make synthetic process observations and retain a witness from [linux_guest_boot.py](../../tests/integration/linux_guest_boot.py) outside the guest. After an explicitly authorized guest reboot, re-run the witness with the previous JSON and require two reconciled invocations with the same endpoint and a different boot ID. Verify service restart, removal, and BPF object cleanup separately. The witness is read-only and does not reboot or install anything.

For sudden disk interruption, use a separate throwaway disk image and an external test controller authorized to stop the guest. Capture synchronized checkpoint notifications outside the guest. Use a distinct event ID per trial and exercise the file sync, rename and directory sync boundaries separately. On recovery compare the externally acknowledged IDs with authenticated committed records, ensure the scratch record cannot be replayed as committed, then retry and verify one durable acceptance per ID. Record guest disk cache mode, filesystem options, failure point and known versus unknown delivery intervals. The ext4 process-kill test on the NUC is prior evidence for a different fault.

Reserve module tests for the separately authorized disposable Ubuntu VM and reviewed module fixture. Preserve kernel signing and lockdown requirements. No NUC reboot, simulated power loss or module action is needed for this plan.

## Interfaces reserved for future Layer 2

- Trust distribution supplies a bounded signed complete snapshot per issuing authority, a monotonic revision, freshness timestamps, and an explicit rollover/recovery policy. Endpoint admission verifies the pinned issuer and local rollback floor before activating the snapshot. The service authenticates the request and resolves tenant, endpoint and issuer scope independently of any user-provided labels.
- Durable ingestion binds the authenticated tenant, endpoint and event ID to the original payload digest. Acknowledgments confirm durable acceptance. Identical retries receive the original disposition. Conflicting payloads under one identity fail. Capacity throttling distinguishes retryable failures from permanent rejection.
- Health export reports a scoped session, boot or authorized continuity marker, elapsed startup, running and shutdown intervals, bounded queue depth and known/unknown losses. The receiver derives silence independently rather than treating missing reports as healthy.

This work implements endpoint-side checks and lab fixtures. The central authority, remote receiver, tenancy and orchestration remain Layer 2 dependencies. [Delivery contract](../adr/0005-deployment.md)
