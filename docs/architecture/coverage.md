# Event coverage registry

The current sensor has bounded Linux event profiles on one verified lab configuration. Record a native source, field semantics, tests and cost for each additional profile.

| Attribute | Linux successful exec |
| --- | --- |
| Event and source | process.exec from sched:sched_process_exec |
| Meaning | Successful kernel image replacement. Application execution and exit status are separate observations |
| Default fields | Event and session IDs, capture and receipt times, source and executable build digest, OS, architecture, configured endpoint UUID, host TGID and optional-field statuses |
| Opt-in laboratory fields | Event-time parent TGID, comm, tracepoint filename, real UID and GID and boot-scoped process key |
| Excluded observations | Fork or clone alone, failed exec, process exit, canonical image path, arguments, environment, full ancestor history through collection gaps, and unrelated operation types |
| Verified configuration | [Ubuntu 24.04.5 x86_64 and 6.8.0-151-generic](../development/linux-exec-m1.md). Other native configurations remain unverified |
| Cost | One 256-byte payload per accepted hook hit, ring metadata, per-CPU counters and JSON framing. [Measured CPU, RSS and latency](../../PERFORMANCE.md) |

The optional [lifecycle profile](linux-lifecycle.md) adds process.create from sched_process_fork and process.exit from taskstats_exit for the last thread. The [test evidence](../development/linux-lifecycle.md) documents coverage, bounded loss and resource costs.

The [stable parent edge](../development/linux-ancestry.md) is available on opted-in creation and detailed exec when the required fields are readable.

The opt-in [file profile](../development/linux-files.md) observes successful regular-file object opens from do_filp_open in one cgroup. Other file operations have separate gates. The [stream connect profile](../development/linux-network.md) observes scoped successful IPv4 and IPv6 addresses and ports at the helper boundary.

Process creation establishes a new task or process. An execution attempt requests a replacement and may fail. Successful execution replaces the image and can retain the PID. Process exit requires evidence that the last thread is exiting before it can be described as termination of the process.

Scoped [credential transitions](../development/linux-credentials.md) and [memory protection requests](../development/linux-memory.md) passed on this boot. The [module hook preflight](../development/linux-kernel-activity.md) establishes attachment only.

Scoped socketpair and UTS namespace observations also passed. See the [completion audit](../development/linux-layer1-completion-audit.md) for the exact gaps and attachment-only module evidence.

## 2026-12-22 • Linux development build

The [scoped object groups](../development/linux-service-implementation.md) add eight file, twelve socket and five task context hooks. These are implementation candidates with no runtime evidence. Preserve prior coverage grades until positive, negative and loss controls pass.

### 2026-12-22 • Service follow-up

Ten new optional hooks and additional exit tracepoints are implemented for the [evidence scope](../development/linux-service-followup.md). Entry observations, positive transfer results, signed operator assertions and inferred relationships must remain distinct. Native validation is pending for every new hook.
