# Linux exec laboratory evidence • 2026-12-15

## Build and privilege scope

- Ubuntu 24.04.5 x86_64, kernel 6.8.0-151-generic, two online CPUs, 4096-byte pages. Running tracefs confirmed `sched:sched_process_exec` with ID 323 on this boot and the recorded dynamic filename layout. cilium/ebpf resolved the ID by name at attachment.
- [Official Go archive](https://go.dev/dl/) go1.27.5, SHA-256 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`, installed under `/home/helios/.local/helios-toolchain/go1.27.5`. cilium/ebpf and bpf2go v0.22.0 declare Go 1.25.0. Go and module checksum verification use the official services and the checked-in sums.
- Preinstalled packages include clang-18 and llvm-18 `1:18.1.3-1ubuntu1`, libbpf-dev `1:1.3.0-2build2` and bpftool v7.4.0. C generation uses little-endian BPF with Clang 18, llvm-strip 18, the Ubuntu UAPI include directories and CO-RE relocations.
- Observed binary SHA-256 `3c8ccdff784e078ffb51fcef081f0733be621855c8fdbfa0ab21c698823c2245`. BPF object SHA-256 `064d59163e8ac1b1e553aa2e2a11678f71612ba5770c7dfe1dd46318dd1d769f`. Runner SHA-256 `25ea54616ecf3642852163451ac99f0694f4ce06908dbfd6aec6ac45556ecc53`. Both native runs used verified protected temporary copies and private, bounded pipes. `GOMAXPROCS=1`, `CGO_ENABLED=0` and one Go build job. No persistent privileges or protection changes.
- BPF loader ran as UID 0 with `no_new_privs` and a bounding set of CAP_BPF, CAP_PERFMON and CAP_SYS_PTRACE. The latter supports PID 1 namespace metadata inspection on this host. Development used UID 1000. The detail verification compared known values from synthetic launches, including UID/GID 1000.

## Native results for the measured binary

| Check | Observed |
| --- | --- |
| Minimal profile | 27/27 controlled successes, 20 negative controls with no match, both CPUs, 27 submitted and written, zero losses |
| Detailed profile | 27/27 successes, 20 negative controls with no match, both CPUs, 27 submitted and written, zero losses. Verified parent and credentials, source filename including shebang and relative cases, comm, event IDs and CLOCK_MONOTONIC launch windows. Both regular and non-leader repeats preserved the process key. One long filename omitted and counted |
| Deliberate saturation | Paused reader while 45 launches ran at under 10/s. After resuming delivered a fresh success. 46 hook hits, 30 failed reservations, 16 submitted and written. Counters reconciled with degraded terminal state |
| Signal and failure cleanup | Clean shutdowns 0.055s, 0.068s and 0.224s for minimal, detailed and saturated runs. Broken stdout, broken stderr and full stdout exited 1 in 0.031s, 0.224s and 0.332s respectively. Harness confirmed owned program, map and link IDs were gone |
| Measurements | [Paired CPU, RSS and latency results](../../PERFORMANCE.md) |

The first saturation attempt expected a 4 KiB data area to hold 16 records before recovery. Linux keeps the producer within a capacity-minus-one limit, so a 248-byte payload with its 8-byte ring header fits 15 times. Correcting the harness established recovery and the exact observed loss. [Kernel ring reservation](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/ringbuf.c#L379-L408)

## Security review

The loader reads a fixed embedded object and checks its digest. It validates configuration and namespace metadata before loading, performs no arbitrary kernel write, does not pin handles, and tears them down on terminal errors. The BPF program initializes the complete record, bounds dynamic filename reads, requires valid helper results before making optional claims, and increments per-CPU counters outside the ring reservation path. The Go decoder checks record length and fields before normalization, with bounded and independently checked JSON. The agent writes only to its caller's bounded local pipes. The detail profile is intentionally host-wide, so test telemetry was held in restricted memory and discarded.

Residual risks include pre-hook kernel losses, a privileged foreground process throughout collection, no durable delivery or mid-session health reporting, and limited host coverage. A malformed producer or compromised kernel can forge observations. Local pipe supervision and lab isolation remain operator responsibilities. Distribution and independent security review are separate gates.

## Negative startup controls

The same binary rejected an invalid endpoint, an unsupported output descriptor and a capability-bounded launch that omitted each required cap individually. Missing CAP_SYS_PTRACE failed preflight. Missing CAP_BPF or CAP_PERFMON failed load. All emitted zero event lines and returned nonzero. The successful startup exposed a perf-event BPF link. Its observed capabilities require no CAP_SYS_ADMIN on this host.


## Hardened binary and native failure coverage

The reproducible build uses `-trimpath -buildvcs=false`. The working checkout and an independent temporary checkout generated an identical BPF object and bit-identical Go binary before the final schema validation hardening. The corrected executable SHA-256 is `210d4987a7c9808ba00d006dcffb522ade2361d3bd38e8c6c6c702d8685eb135`. The embedded object digest and runner above are unchanged. Benchmark results distinguish the measured artifacts.

The final binary repeated the exact 27/27 success and 20/20 negative-control results in each profile, with zero reservation failures. Saturation again reconciled 46 hits, 30 reservation failures and 16 complete writes, including the recovery event. Clean shutdowns took 0.211s, 0.198s and 0.226s. Broken stdout, broken stderr and full stdout exited 1 in 0.033s, 0.282s and 0.328s.

The [fault harness](../../tests/integration/linux_exec_failures.py) applied syscall-denial filters only to individual test children. An injected program-load denial returned the verifier stage, a ring mapping denial returned ring_reader, and a perf attachment denial returned attach. All exited 1 before readiness. An injected final counter lookup failure occurred after readiness, exited 1 and reported unresolved totals. All four checks verified no new BPF program, map or link IDs remained. A native preflight test rejected a deliberately mismatched embedded digest. Tests in isolated child mount and time namespaces also rejected missing BTF and mismatched namespace scope with no event output.

Go unit tests, vet, a bounded decoder fuzz check and the one-job race test passed. Cached dependency verification succeeded. Binary-mode govulncheck v1.11.0 reported no known vulnerabilities for the reviewed build. Cross-target package selections verified the native Linux package is excluded on Windows amd64 and macOS arm64. No native test ran on either platform.

The final schema review found and fixed a contradiction where a record with a present required field could also mark that field unavailable. The producer and reader now reject such status paths. The regression test covers process.pid without changing the native record or source data.

## Test disposition

| Gate | Result |
| --- | --- |
| T1 native ABI and object | Passed C/Go layout and decoding checks, bounded fuzz run, object inspection, checksum and offline regeneration |
| T2 schema and privacy | Passed producer and parser fixtures, incompatible format and status rejections, default-mode minimization and live marker checks |
| T3 time and identity | Passed independent monotonic windows, clock-jump and reuse fixtures, root credential fixture, distinct events and repeated and non-leader exec identity |
| T4 preflight, load and facilities | Passed on the target kernel. Injected verifier, ring mapping and attachment failures, removed capabilities, corrupt object, missing BTF and wrong time namespace all rejected safely |
| T5 and T6 live semantics | Passed exact positive and negative controls on both CPUs and field validation in both modes |
| T7 saturation | Passed bounded saturation, reported loss, fresh delivery and full terminal reconciliation |
| T8 lifecycle and output | Passed idle signals, full and broken pipes, processed, rejected and write-failure accounting, detached ID checks and final counter failure. Detach error propagation was checked in a unit fixture |
| T9 cost | Passed both provisional CPU and RSS targets in three final paired trials. Matched all 180 controlled execs with zero reported loss |
| Blocked | Managed Codex sandbox initialization under the existing host policy. Approved UID 1000 fallback supported regular work |
| Pending or unsupported | Other native kernel and platform combinations, hotplug, continuous unattended operation, general process ancestry, distribution and independent security review |

**Disposition.** M1 passes for the authorized Linux laboratory profile on this boot. Proceed with the next Layer 1 increment, process creation and termination, subject to its own source and test criteria.
