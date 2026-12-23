# Linux acceptance run • 2026-12-23

The disposable Ubuntu 24.04.5 VirtualBox guest answered verified SSH and passwordless sudo. It ran Linux 6.8.0-155-generic with BTF, four guest CPUs, ext4 and systemd 255. The matching test module was built from the reviewed fixture against Ubuntu -155 headers. The owner had confirmed HELIOS-Before-Testing. Only the disposable guest ran privileged collector, module and reboot tests. Source and evidence stayed local.

## Verified results

| Area | Evidence |
| --- | --- |
| Core execution | The minimal and detailed profiles each matched 27 successful execs and 20 negative controls across four guest CPUs. A 4 KiB ring exercise counted 46 hits, 30 reservation failures and 16 submissions. Broken output and injected verifier, reader, attach and counter failures reported failure and cleaned up. |
| Lifecycle and ancestry | Six controlled processes produced 16 matched observations. Extended evidence matched 28 lifecycle observations across clone variants, a restricted PID namespace, four signals and two high exit statuses. Two observed parent edges survived a controlled reparent operation. |
| Files, credentials and memory | Prior file open and scalar I/O controls, credential snapshots and protection flags passed. The expanded file profile matched rename, link, unlink, attribute observations and five-byte readv and writev results. Mapping and credential activity passed the new scope check. A UTS namespace switch matched the independently read inode. |
| Network and IPC | Native IPv4 and IPv6 stream and result controls passed. The expanded socket profile matched UDP send and receive in both families plus TCP bind, listen, accept, shutdown and close observations. UNIX bind and connect, FIFO and conventional D-Bus socket request passed scoped checks. TCP send and receive each reported six bytes. |
| Kernel and scope | The reviewed module generated one formation and one teardown record and was removed. A read-only BPF inventory produced a scoped BPF check. The System V attach check matched the fixture segment ID. The extended syscall profile reconciled 93 total observations with zero discarded or failed submissions. Scoped data came from the selected cgroup. |
| Service trust and least privilege | The transient non-root check passed. Signed foreground authorization, signer retirement and suspension passed. The sealed durable collector persisted five controlled launches, stopped after its signed authorization was withdrawn, rejected an unauthorized restart and detached its BPF resources. |
| Local storage | All three ext4 process-kill checkpoint rehearsals and real ENOSPC recovery on a separate 12 MiB ext4 image passed. The signed durable service restarted after SIGKILL and authenticated 95 stored records. It started at the next VM boot and authenticated 409, including all previous 95. Offline key replacement preserved 411 IDs, rejected the old key and collected after restart. The deliberate 4,096-record cap preserved 739 existing records and stopped after three accounted append failures. |
| Short concurrent delivery | The mixed test delivered all 95 pre-reconnect IDs and 25 offline plus 20 recovery controlled execs. Two children matched the scoped activity and process identities. One receiver exit after commit produced a retried acknowledgment. A conflicting duplicate was denied. The terminal result reconciled 178 new persistent records, one initial record, 171 retired records and eight authenticated pending records. One pending record had already reached the receiver. Exact local retirement remained tied to the received acknowledgment. |
| Watchdog | A 12-second guest unit pause preserved the same service invocation. Stopping just the collector triggered a restart and retained an explicit unknown tail. The health checker distinguished the expected delivery outage from capture failure. |
| Release and package | Distinct collector builds passed signed install, upgrade and rollback. Interrupted stage, stale authorization and tamper denial passed. The unprivileged package root passed reproducibility, signatory and tamper checks and signed install, upgrade, rollback and removal with idempotence and stale-ticket denial. The host dpkg needrestart status hook lacked permission to write its host marker during the local package regression. The package database and installed files stayed inside the isolated root. |
| Local automated checks | Go tests, vet, race checks for core packages, two bounded fuzz runs, unit syntax checks, Python fixture tests, object regeneration and the pinned module cache integrity check passed. Added focused checks for issuer recovery, live mutual TLS receiver CA overlap and removal, client revocation and catalogue withdrawal. SHA-256 verified all three transferred artifacts. Binary-mode vulnerability scans reported no matches for those binaries against the database consulted for this run. |

## Failures found and corrected

- The D-Bus hook was rejected by the verifier for a variable read length. It now makes bounded, constant-sized reads before comparing the two conventional socket names.
- Ordinary UDP sendto uses a path that bypasses sock_sendmsg. The selected IPv4 and IPv6 UDP protocol hooks capture the successful operation. Address family filtering keeps an IPv4-mapped IPv6 send from appearing twice. Historical socket sources remain decodable. [Linux socket implementation](https://github.com/torvalds/linux/blob/v6.8/net/socket.c)
- Ordinary close reaches filp_flush while bypassing filp_close on this kernel. The probe moves to the regular-file flush entry and preserves historical JSON acceptance. A flush request does not prove final reference release. [Linux close implementation](https://github.com/torvalds/linux/blob/v6.8/fs/open.c)
- The delivery fixture had included hidden, unsynced staging files in its backlog snapshot. It now requires published records, checks receiver presence of every pre-reconnect ID and independently replays any remaining terminal records. It distinguishes an unconfirmed response from event loss. A deliberate delivery outage must report degraded delivery health with normal capture.
- The regression now checks bounded write retries, a successful retry with an unchanged storage timestamp and no deletion after an acknowledgment for a different payload. Guest fixture preflight binds to the explicitly selected kernel.

## Performance and long-run status

The 90.18-second active durable service arm matched all 261 controlled execs. The service used 4.65% of one core and a 54,554,624-byte peak cgroup memory. Host CPU changed from 1.566% to 3.715%. The baseline completed 198 controlled execs, so the 2.149 percentage-point difference is an observation from unequal workloads. The short mixed path reconciled 178 persisted records with capture-to-sync p95 bounded by 57.023 ms, append-to-sync p95 bounded by 16.777 ms and a 2.360 ms maximum capture-to-reader delay.

The continuity trial started at 14:40:26 UTC and exited with status 1 at 14:56:11 UTC. At 14:55:39 the supervisor reported heartbeat_missing with 3,494 records pending and an unknown capture tail. systemd restarted the service at 14:55:44 and the replacement collected 50 more records before another missed heartbeat. The last receipt showed 3,544 pending records occupying 3,105,057 ciphertext bytes. The workload last reported 2,645 controlled launches. The receiver stayed offline, so no replay took place. The fixture removed its spool and BPF resources during cleanup.

The independent guest timing probe observed 30 intervals of at least one second and a maximum of 2.742 seconds. The guest kernel separately reported an 18.659-second clocksource readout interval after the collection failure. The heartbeat deadline explains why the service stopped. These observations alone cannot identify what delayed the guest. The 36,000-launch continuity gate remains open. Compare the guest timestamps with VirtualBox host logs before another long trial.

## Short heartbeat diagnostic

The short guest trial exercised 180 offline launches over 46.63 seconds and 20 controlled launches during replay. The receiver recovered all 498 published outage records and accepted 543 unique records in total. The lost acknowledgment was retried and the conflicting duplicate was rejected. Terminal accounting reconciled 544 new records plus two initial records with 543 retired and three retained. The same collector invocation reported one recovered health gap, zero kernel reservation failures and zero native discards.

An independent NUC observer recorded the receive times of guest monotonic samples and emitted a silence alert after 3.005 seconds. The guest observer then measured a 7.569-second interval and the NUC had measured a 7.559-second receive gap. The guest's local witness reported a 6.861-second sampling gap near the same time. The separate timings show a delay outside the collector's heartbeat path. They do not identify its source at the VirtualBox host. The NUC lacks host access. Compare the previous failure at 14:55:39 and 14:56:02 UTC and the diagnostic gap ending at 18:34:12 UTC with VBox.log and the host's sleep, scheduling and storage logs. Select the guest on the VirtualBox host with `VBoxManage list runningvms` and read the matching log with `VBoxManage showvminfo "<VM UUID>" --log=0`. [Oracle VirtualBox log command](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html#vboxmanage-showvminfo)

The controlled regression preserved the same invocation through a deliberate 12-second pause of both service processes. Stopping only the collector triggered the supervisor timer at 18:35:03.946 UTC, with a zero-millisecond rounded overrun and an unknown capture tail. The independent NUC observer saw the manager restart counter reach one. Both test runs exited zero and removed their fixture service and BPF resources.

The updated launcher adds the observed UTC time, expiry trigger, deadline overrun, a pending fresh-sample flag and the age of any observed in-progress durable write to failed heartbeat receipts. The existing watchdog deadlines are unchanged. The guest-verified launcher SHA-256 was `ad258c41cab20a07c344f31cf1838529971d03d2393e2ddd6770c8702925c666`. Private observer logs are in `build/heartbeat-diagnostic/` on the NUC. The audit stays at 70%, with full continuity pending.

## Artifacts

| Artifact | SHA-256 |
| --- | --- |
| Agent | 2603ce26ee0624d21ad2c78e856af2c9b695260b97314c65078e8b9b4c88ff9b |
| Release launcher | 705a80c3d79af7ff650aeec2998a590f276b6f8db947dc89eebd77e753580b09 |
| Spool tool | fb95589b8c04e261224720da91183608d6a41f32b78b503d750ff29b7cadc64f |
| Object BPF ELF | b5ed6df05975a202ebe14d1c445ebf2f60bb374fa902ccb82ddd029e2bbd6319 |

## Limits and remaining gates

Sudden power interruption still needs the VirtualBox host to stop the guest at the individual storage checkpoints. The reboot and process-kill tests cover separate fault modes. The older 1.023-second latency outlier has no recorded phase marker, so this run cannot attribute it retrospectively. Full flow lifetime, per-request async I/O completion, automatic container lifecycle discovery, split loader and service identities, independent signing custody and fleet operation remain outside the verified scope of this run. Use only the disposable guest for native recovery tests. [Exact VirtualBox steps](linux-virtualbox-acceptance.md#manual-virtualbox-power-loss-exercise)
