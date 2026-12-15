# Known limitations

- Linux amd64 execution telemetry has lab evidence on one Ubuntu kernel. Other kernel builds, CPU hotplug, containers and other operating systems need native evidence. The foreground binary is a laboratory artifact.
- The tracepoint captures successful image replacement during attachment. It has no pre-attach history, failed-attempt events, container attribution or complete ancestry. Opt-in lifecycle support adds creation and last-thread termination only for the separately verified hooks. The executable filename is the tracepoint spelling. Task comm is kernel-bounded. Detailed mode omits filenames longer than 191 bytes and strings that fail encoding or safety checks.
- Process correlation is scoped to a provisioned endpoint UUID and boot. Detailed exec and creation carry stable parent keys when the event-time kernel fields are readable. There is no standalone reparent notification or persisted lineage through gaps. Namespaces, reuse and reparenting limit downstream joins. Capture time is local monotonic time. UTC is receipt time and can move backward.
- The file profile reports successful regular-file object opens in one explicitly configured cgroup. Reads, writes, renames, deletes, path identity and full file lifetime coverage remain open. Device/inode values can be reused.
- The network profile observes successful synchronous IP stream connect returns in one explicitly configured cgroup. It excludes async outcomes, refused attempts, datagrams, listeners, accepted sockets and packet data. Address rewriting and later traffic are outside the source.
- Credential observations are per task at commit entry and cover selected numeric IDs and capability sets. Broader privilege telemetry remains pending.
- Memory coverage includes successful nonzero-length protection requests in the opted-in cgroup. Allocation, mapping, actual per-page changes and cross-process memory activity remain open.
- Ring loss is measurable after BPF entry. Perf trace preparation, pre-attach and post-detach activity, a compromised kernel and crashes can create gaps outside clean terminal accounting. A stalled consumer can force a nonzero stop and unresolved totals. There is no durable receipt or offline buffering in this increment.
- The loader ran with bounded capabilities under UID 0 in the lab. Long-running privilege separation, persistent service operation, unattended recovery, broad compatibility and distribution review remain open.
- Detailed mode exposes bounded host-wide names, paths and real credentials to its dedicated event consumer. Its use is limited to the authorized isolated laboratory. Default mode collects TGID and timing.
- The [Codex workspace sandbox](docs/development/codex-sandbox.md) still fails before command launch. Ordinary builds used an authorized fallback under UID 1000. Codex sandbox behavior is independent of the native feature result.
- Independent security assessment, redistribution review, packaging, authenticated transport, detection, enforcement and enterprise validation are future work.

Record defects with an affected version, reproduction, impact, mitigation and retest evidence. See [progress](PROGRESS.md).
