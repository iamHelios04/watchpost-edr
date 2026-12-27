# Known limitations

The [live activity viewer](docs/development/linux-live-view.md) is a bounded, single-guest diagnostic view. Without opt-in history the rows are volatile. History covers only admitted rows, exposes record IDs and order on disk, and stops at capacity. It cannot detect a rollback of the entire database or reconstruct a missing tail. Search covers the displayed page. Sessions have gaps. It does not reconstruct missing command lines, paths or ancestry. Native browser validation against the final reusable supervisor, persistent operation, privacy review and production fleet acceptance remain open.

The schema 0.19 TCP profile covers only observed active opens and subsequent `tcp_set_state` transitions for their tracked socket. Passive opens, activity before attachment, and transitions outside this function remain outside that scope. Tracking stops at detach and may lack a terminal event. The optional 2,048-entry map is bounded and map update failures count as discarded observations. Expanded namespace context observes the incoming nsproxy at switch entry. User namespace, active PID namespace, and independent coverage of all clone transitions remain open. Runtime evidence for these changes is pending.


- Linux amd64 execution telemetry has lab evidence on one Ubuntu kernel. Other kernel builds, CPU hotplug, containers and other operating systems need native evidence. The foreground binary is a laboratory artifact.
- The tracepoint captures successful image replacement during attachment. It has no pre-attach history, failed-attempt events, container attribution or complete ancestry. Opt-in lifecycle support adds creation and last-thread termination only for the separately verified hooks. The executable filename is the tracepoint spelling. Task comm is kernel-bounded. Detailed mode omits filenames longer than 191 bytes and strings that fail encoding or safety checks.
- Process correlation is scoped to a provisioned endpoint UUID and boot. Detailed exec and creation carry stable parent keys when the event-time kernel fields are readable. There is no standalone reparent notification or persisted lineage through gaps. Namespaces, reuse and reparenting limit downstream joins. Capture time is local monotonic time. UTC is receipt time and can move backward.
- The file profile reports successful regular-file object opens in one explicitly configured cgroup. The opt-in scalar I/O extension adds reads and writes. Renames, deletes, path identity and full file lifetime coverage remain open. Device/inode values can be reused.
- The network profile observes successful synchronous IP stream connect returns in one explicitly configured cgroup. It excludes async outcomes, refused attempts, datagrams, listeners, accepted sockets and packet data. Address rewriting and later traffic are outside the source.
- Credential observations are per task at commit entry and cover selected numeric IDs and capability sets. Broader privilege telemetry remains pending.
- Memory coverage includes successful nonzero-length protection requests in the opted-in cgroup. Allocation, mapping, actual per-page changes and cross-process memory activity remain open.
- Offline buffering, signed startup, managed peer identity and CRL, mutually authenticated loopback transport, signed release activation and transient supervised collection are bounded lab profiles. Managed production trust and live remote replay remain open. The dedicated disposable guest verified signed durable exec collection, boot startup and the reviewed module lifecycle.
- Ring loss is measurable after BPF entry. Perf trace preparation, pre-attach and post-detach activity, a compromised kernel and crashes can create gaps outside clean terminal accounting. A stalled consumer can force a nonzero stop and unresolved totals. The standalone lab spool has durable local storage and authenticated delivery receipts. The durable exec supervisor reports committed and unconfirmed writes on exit. An abrupt crash can prevent a receipt, and intervals outside the observed session remain unknown. A full spool stops collection after bounded manager retries. The optional live sender is limited to an explicitly authorized loopback receiver. The operator must stop the writer before using manual replay or retention commands. An expired or permanently rejected oldest event blocks online replay pending operator action. Offline key rotation requires a planned stop and both keys. Managed rotation and sudden power-loss evidence are pending.
- The loader ran with bounded capabilities under UID 0 in the lab. Long-running privilege separation, persistent service operation, unattended recovery, broad compatibility and distribution review remain open.
- Detailed mode exposes bounded host-wide names, paths and real credentials to its dedicated event consumer. Its use is limited to the authorized isolated laboratory. Default mode collects TGID and timing.
- The [Codex workspace sandbox](docs/development/codex-sandbox.md) still fails before command launch. Ordinary builds used an authorized fallback under UID 1000. Codex sandbox behavior is independent of the native feature result.
- Independent security assessment, redistribution review, system packaging, external transport, detection, enforcement and enterprise validation are future work.

Record defects with an affected version, reproduction, impact, mitigation and retest evidence. See [progress](PROGRESS.md).

Optional file I/O adds positive scalar read and write observations inside the file cgroup. Vector I/O, rename/unlink, metadata mutations, file lifetimes and data contents remain outside the profile. Offline enrollment covers operator-issued endpoint certificates and local rotation. Reachable authority automation, client revocation, independently durable trust revisions and clock recovery remain open. Runtime capability dropping retains the original UID and open BPF objects. It has a bounded lab proof and remaining boot/worker isolation gates.


The disposable VirtualBox soak uses an opt-in bounded recovery policy for delayed heartbeat timers. It still requires a fresh kernel-counter sample after a pause and leaves a genuinely stalled collector to the restart policy. The original 11.9-second guest clock-readout gap has no confirmed host-level cause. A full two-hour outage and catch-up result remains pending.

A second interruption on December 17 exceeded the guest watchdog. The kernel identified a 39-second soft lockup. Neither the affected task name nor guest-only timing establishes a VirtualBox host fault. A restarted session can recover durable records while events from the monitoring gap remain unknown.

Extended credential records, scoped network return values and durable mixed profiles have offline tests only. Do not infer verifier acceptance from successful relocation. Signed configuration checkpoints and CRL imports rely on protected local state. The Debian lab test uses an alternate root with a host status hook denied access to /run/needrestart. It does not demonstrate a supported live system upgrade. Prior guest outage and scheduling failures remain unresolved.

The syscall profile is all-or-nothing and can add host hook overhead even when the chosen cgroup is idle. Return observations cannot attribute target files, sockets, namespaces or effective changes. The aggregate counters cannot attribute losses per hook.

The optional health timer samples every 15 seconds. A short restart may occur between checks. Journal retention depends on the host. A VM-wide stall needs an independent external observer. Live timer and reboot validation remain open.

Configuration delegation applies to signed foreground sessions with protected launcher inputs and state. Local checkpoint deletion, restoration, operator root replacement, supervised policy revocation, trusted clock recovery and automatic distribution need separate protection and tests.

Minimal execution ancestry has local ABI and supervisor checks. The changed exec object still requires native verifier, controlled exec regression and mixed replay on the guest. A missing kernel identity read must remain explicit.

Optional post-ack ancestry compiled and remains untested. The provisional history limits are 24 hours, 4,096 records and 8 MiB ciphertext. History cannot prove continuous parentage, bridge collection sessions or reconstruct evicted records. There is no independent cleanup while the service is stopped or automated history-key rotation. Extra synchronous writes may affect delivery latency and free space. An archive error stops draining until recovery.

## 2026-12-22 • Linux development build

New hook groups, trust snapshots, configuration cancellation, key changes, status and packaging have build-only or source-only evidence. Per-send I/O and extra hooks may affect capacity. Receiver policy changes cannot cancel an in-flight send. Endpoint issuer rollover, independent rollback protection, stopped-history expiry and automated commissioning remain open.

### 2026-12-22 • Service follow-up

The [new implementation](docs/development/linux-service-followup.md) supersedes earlier descriptions of missing stopped-history maintenance, supervised policy withdrawal and issuer replacement. These paths remain untested. Group membership is a four-ID prefix. TCP cookies can be unavailable. Bus path matches cannot identify authenticated peers. Container identity requires an operator assertion. A sustained full store still stops collection after bounded retries. The isolated package tool cannot repair a damaged dpkg database.

## 2026-12-23 • Native validation

The latest guest checks passed short delivery recovery, workload scoping, package lifecycle, policy withdrawal and service reboot. The two-hour run and host-driven power cuts remain separate gates. The file close hook reports flush entry and does not establish release of the final reference. UDP observations report protocol hook results rather than verified delivery or destination attribution.

## 2026-12-24 • Repeated VM scheduling gaps

The guest reported CPU 2 stalls of 52 and 47 seconds on separate attempts. Each exceeded the lab watchdog deadline. The guest journal alone cannot attribute the delay to a particular host condition. The revised service and diagnostic replay path await validation. A restart can recover committed records, but events during a capture gap remain unknown. The post-stop report requires systemd to be able to run the matching launcher. The manager restart count can reset and supplies only a local warning about prior coverage.

**Layer 7.** Offline task scope review uses a manually provisioned signing authority and an exact stopped snapshot. Dedicated process lifetimes have native lab coverage. Interactive agent attribution, managed key distribution and live enforcement remain pending. File identity cannot establish pathname or inode continuity.

Live Linux review requires a trusted dedicated sensor feed and a supervised single-exec worker. Child ancestry leaves permission unknown. The Codex observer requires a cooperating app-server client. Central deployment, independently retained anchors, real interactive approvals, third-party agent and cross-platform validation remain pending. [Acceptance matrix](docs/development/layer7-live.md#acceptance-evidence-and-boundaries)

Layer 8 is a loopback lab console with manual case import, fixed shared storage limits and a single host. SSO supports one issuer and either a pinned key or HTTPS key rotation. Server sessions do not follow provider logout. Release campaigns require protected pre-positioned artifacts and local installers. Relay reports cannot prove the running binary version. The current release replaces prior delivery status. Archive verification scans the history and needs an independent checkpoint to detect truncation. Manual logical retirement leaves metadata and backup copies. Remote identity and SIEM interoperability, native rollout and service transitions, independent archive rotation, shared-disk fairness, sustained overload, multi-host failover and independent assessment remain open.
