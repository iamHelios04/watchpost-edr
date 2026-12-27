# Compatibility matrix

The build-only Linux schema 0.19 profiles use `tcp_set_state(struct sock *, int)` with the tracing socket-cookie helper, or `switch_task_namespaces` with CO-RE namespace inode reads. Optional namespace fields depend on target BTF and the kernel configuration. Native verifier, attachment and runtime compatibility are pending. Existing wire 0.17 namespace records remain readable.


No platform is certified or supported. [Host observations](docs/development/environment.md) describe one boot. A build, version string or readable BTF file alone cannot pass the runtime tests.

| Target | Evidence | Next gate |
| --- | --- | --- |
| Ubuntu 24.04.5 x86_64, 6.8.0-151-generic | [Live test evidence](docs/development/linux-exec-m1.md). Verified loader BTF, CO-RE, ring buffer, tracefs, two-CPU delivery, loss and cleanup. UID 1000 denied tracefs | Repeat on other boots and configurations before making any support claim |
| Other 6.8 builds, Linux 5.15 and 6.17, Ubuntu 22.04 and 24.04 | Unverified lab candidates | Record exact distro, kernel, architecture and policy per combination |
| Ubuntu 20.04 lab | Unverified. Older kernels may lack ring buffers | Probe required features. No perf-buffer fallback in M1 |
| Enterprise Linux, other architectures or byte orders, containers | Deferred | Separate feature, identity and native test matrix |
| Windows ETW and optional Event Log | Unsupported, independent providers | Test session permissions, event versions, rundown, loss reporting and coexistence per OS build and architecture |
| macOS Endpoint Security | Unsupported | Confirm entitlement, signing, deployment, privacy approval, message versions, sequence gaps and restart |
| macOS Network Extension | Unsupported, separate from Endpoint Security | Select provider and supported deployment model. Test permission denial, privacy boundaries and recovery independently |

The optional [process lifecycle profile](docs/development/linux-lifecycle.md) requires both the verified raw fork tracepoint BTF contract and the internal `taskstats_exit` fentry prototype with its group-death argument. This capability was verified only on the listed Ubuntu boot.

The optional [file-open profile](docs/development/linux-files.md) additionally requires cgroup v2 and a verified `do_filp_open` fexit BTF signature. Its exact-cgroup scope and inode/device semantics have native evidence on one boot.

The optional [stream connect profile](docs/development/linux-network.md) requires cgroup v2 and the verified `inet_stream_connect` fexit BTF contract. Native evidence includes IPv4 and IPv6 loopback only.

The [credential profile](docs/development/linux-credentials.md) requires cgroup v2 and compatible commit_creds and capability BTF layouts.

The [memory profile](docs/development/linux-memory.md) requires cgroup v2 and the verified do_mprotect_pkey prototype.

The [IPC and UTS profiles](docs/development/linux-ipc-namespace.md) require matching socketpair and unshare BTF prototypes. [Positive module events](docs/development/linux-kernel-activity.md) remain pending.

## Linux preflight contract

1. Confirm running build and architecture, BPF syscall, tracing, tracepoints, perf events and BPF events. Record BTF availability. Inspect the compiled object for actual type and relocation requirements before declaring target BTF essential. CO-RE adapts compatible type layouts. It cannot add missing hooks or permissions.
2. Resolve `sched:sched_process_exec` by name on each target boot. Confirm that [`format`](https://docs.kernel.org/trace/events.html) names the requested event and reports the same numeric ID as its tracefs `id` file. The [candidate cilium/ebpf loader](https://github.com/cilium/ebpf/blob/v0.22.0/link/tracepoint.go) resolves the ID through tracefs. Never reuse an observed ID on lookup failure. Denial, absence and inconclusive metadata require distinct diagnostics. Validate only the layout dependencies of the object. The default profile does not collect tracepoint payload fields. Detailed mode requires the verified dynamic filename locator shape. The shared BPF object uses CO-RE in both modes. Stop on identity conflicts or an incompatible required field.
3. Evaluate CAP_BPF and CAP_PERFMON as candidates for the approved loader, including independent filesystem access, kernel policy and resource limits. Verify the minimum on each kernel. The lab run used UID 0 with a temporary three-capability bounding set, including CAP_SYS_PTRACE for access to PID 1 namespace metadata. No persistent grants were made. The strict minimum still requires independent testing. A successful owner read cannot substitute for the loader's own lookup. Never grant broad persistent privileges as a shortcut. See [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html).
4. Fail startup with a reason on a missing essential capability. Optional unavailable fields require a reason and a tested compatible path. Recheck after changes. Preserve policy and kernel settings. Require [test evidence](TEST_PLAN.md) before changing status.

For each test record exact build, architecture, byte order, page size, loader version, privileges, active policy, namespace scope, native ABI, event version, expected failures and cleanup evidence. A cross-build covers compilation only. Revoke a support claim or mark it degraded when regression evidence changes. See [adapter boundaries](docs/architecture/platforms.md).

The [ring-buffer design](https://www.kernel.org/doc/html/latest/bpf/ringbuf.html) requires a power-of-two data capacity. Confirm page alignment and allocation on the target. Within the authorized lab, create the intended ring and per-CPU counter map, load the exact program through the verifier, open the reader, attach and demonstrate submission and consumption. Verify detach and cleanup. Require separate evidence of saturation and recovery. No support promise follows from an upstream kernel version.

Signed release activation and bounded service supervision were exercised on the existing Ubuntu amd64 boot with systemd 255. Package-manager behavior, boot enablement, other service managers and kernel versions carry separate compatibility gates. [Completion audit](docs/development/linux-layer1-completion-audit.md)

The optional scalar VFS I/O profile requires x86-64 signed long return values and the verified four-argument file prototypes. Group termination reads use CO-RE and preserve an unavailable result if the fields cannot be read. Runtime capability clearing requires a pure Go Linux amd64 build. Further kernels, service identities and secure-boot configurations require native verification.

The signed durable exec unit passed native verification on an Ubuntu 24.04.5 amd64 VirtualBox guest with Linux 6.8.0-151-generic, systemd 255 and ext4 state. Both the supervisor and collector ran as the dedicated user and cleared runtime capabilities on every sampled thread. The evidence is specific to that guest kernel, service manager and filesystem. [Guest evidence](docs/development/linux-virtualbox-acceptance.md)

Credential 0.14 compiled on amd64 with Clang 18. Offline relocation succeeded against Linux 6.8.0-151-generic. The kernel verifier and guest field tests remain pending. Previous 0.7 JSON can still be read. Use an updated receiver for extended-only transitions.

The optional syscall profile needs 49 named syscall exit tracepoints, signed 64-bit ret at offset 16, matching CO-RE BTF, cgroup v2 and perf tracepoint attachment cookies. Ubuntu amd64 6.8.0-151-generic metadata and offline relocation checked. Native verifier, attach and cookie behavior pending.

## 2026-12-22 • Linux development build

Linux amd64 development build only. The new function hooks require compatible BTF, tracing support and attachment of the entire selected group. No additional kernel, distribution or alternative operating system has been qualified. The optional managed delivery override assumes the Debian binary layout.

### 2026-12-22 • Service follow-up

The opt-in evidence group adds ten internal kernel hooks. The expanded syscall list is selected only with matching evidence and syscall cgroups. Missing tracepoints, incompatible BTF, unsupported seccomp synchronization or group attachment failures are startup errors. No native compatibility claim for these changes.

## 2026-12-23 • Native validation

The disposable Ubuntu 24.04.5 VirtualBox guest ran 6.8.0-155-generic with BTF. The exec and selected optional profiles passed native regressions. This adds evidence for one kernel build. A missing internal hook or incompatible prototype still fails the selected profile.

The Layer 8 console was exercised on Ubuntu 24.04 with Python 3.12.3 and headless Chromium 161 on Linux. Additional browsers, operating systems and external access paths remain unverified.

Layer 8 OIDC and HEC protocol fixtures ran locally over HTTPS. The signed trust fixture exercised the Linux Go receiver through the staged bundle path. Standby and staging use Linux file locking and local filesystem semantics. No commercial identity provider, external SIEM or multi-host cluster was tested.

The Linux AMD64 fleet fixture used separate standard and stripped builds of the same Go agent source with the existing lab catalogue verifier. It verified file activation in temporary roots. No installed payload executed. Ubuntu systemd 255 accepted the private unit definitions in static verification. Unit startup, hardening enforcement, other hosts, physical power failure and production providers remain unverified.
