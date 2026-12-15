# Compatibility matrix

No platform is certified or supported. [Host observations](docs/development/environment.md) describe one boot. A build, version string or readable BTF file alone cannot pass the runtime tests.

| Target | Evidence | Next gate |
| --- | --- | --- |
| Ubuntu 24.04.5 x86_64, 6.8.0-151-generic | [Owner verified tracefs metadata](docs/development/environment.md#owner-verified-tracepoint). Running BTF parsed, offsets corroborated and ring functions present. UID 1000 denied tracefs | Toolchain, authorized loader access and live T4–T9 after offline checks |
| Other 6.8 builds, Linux 5.15 and 6.17, Ubuntu 22.04 and 24.04 | Unverified lab candidates | Record exact distro, kernel, architecture and policy per combination |
| Ubuntu 20.04 lab | Unverified. Older kernels may lack ring buffers | Probe required features. No perf-buffer fallback in M1 |
| Enterprise Linux, other architectures or byte orders, containers | Deferred | Separate feature, identity and native test matrix |
| Windows ETW and optional Event Log | Unsupported, independent providers | Test session permissions, event versions, rundown, loss reporting and coexistence per OS build and architecture |
| macOS Endpoint Security | Unsupported | Confirm entitlement, signing, deployment, privacy approval, message versions, sequence gaps and restart |
| macOS Network Extension | Unsupported, separate from Endpoint Security | Select provider and supported deployment model. Test permission denial, privacy boundaries and recovery independently |

## Linux preflight contract

1. Confirm running build and architecture, BPF syscall, tracing, tracepoints, perf events and BPF events. Record BTF availability. Inspect the compiled object for actual type and relocation requirements before declaring target BTF essential. CO-RE adapts compatible type layouts. It cannot add missing hooks or permissions.
2. Resolve `sched:sched_process_exec` by name on each target boot. Confirm that [`format`](https://docs.kernel.org/trace/events.html) names the requested event and reports the same numeric ID as its tracefs `id` file. The [candidate cilium/ebpf loader](https://github.com/cilium/ebpf/blob/v0.22.0/link/tracepoint.go) resolves the ID through tracefs. Never reuse an observed ID on lookup failure. Denial, absence and inconclusive metadata require distinct diagnostics. Validate only the layout dependencies of the object. The proposed M1 sensor reads no payload, so unrelated layout differences are permissible. Stop on identity conflicts or an incompatible required field.
3. Evaluate CAP_BPF and CAP_PERFMON as candidates for the approved loader, including independent filesystem access, kernel policy and resource limits. Verify the minimum on each kernel. The observed root-only tracefs directory requires a separate access review. A successful owner read cannot substitute for the loader's own lookup. Never grant broad persistent privileges as a shortcut. See [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html).
4. Fail startup with a reason on a missing essential capability. Optional unavailable fields require a reason and a tested compatible path. Recheck after changes. Preserve policy and kernel settings. Require [test evidence](TEST_PLAN.md) before changing status.

For each test record exact build, architecture, byte order, page size, loader version, privileges, active policy, namespace scope, native ABI, event version, expected failures and cleanup evidence. A cross-build covers compilation only. Revoke a support claim or mark it degraded when regression evidence changes. See [adapter boundaries](docs/architecture/platforms.md).

The [ring-buffer design](https://www.kernel.org/doc/html/latest/bpf/ringbuf.html) requires a power-of-two data capacity. Confirm page alignment and allocation on the target. With separate native approval, create the intended ring and per-CPU counter map, load the exact program through the verifier, open the reader, attach and demonstrate submission and consumption. Verify detach and cleanup. Require separate evidence of saturation and recovery. No support promise follows from an upstream kernel version.
