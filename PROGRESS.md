# Project status • 2026-12-15

The owner authorized autonomous Layer 1 laboratory development, including the verified toolchain, bounded privileged tests and local commits. The first Linux amd64 successful-exec sensor is implemented and verified for controlled observation on Ubuntu 24.04.5, kernel 6.8.0-151-generic. The passed M1 laboratory gate is recorded in the [evidence record](docs/development/linux-exec-m1.md).

## Completed

- Built a C eBPF tracepoint program and pinned bpf2go bindings, embedded the verified object, and wired cilium/ebpf map, link and ring-reader lifecycle. The default profile captures only exec TGID and timing. The opt-in lab mode adds event-time parent, real credentials, comm, tracepoint filename and boot-scoped process identity.
- Added a versioned JSON producer and reader, explicit field status, configured endpoint UUID, monotonic capture time, UTC receipt time and immutable provenance.
- Exercised native load and CO-RE, successful and failed exec, fork-only controls, both CPUs, repeated exec, process fields, cancellation, output failure, ring saturation and BPF object cleanup. Stored sanitized outcomes.
- Installed the official checksum-verified Go toolchain under the development user. Reused the installed Ubuntu Clang, LLVM, libbpf headers and bpftool. Documented the [sandbox limitation](docs/development/codex-sandbox.md).

## Current gate

See the [test disposition](docs/development/linux-exec-m1.md) and [measurements](PERFORMANCE.md). A feature test on a single boot grants laboratory evidence for that combination. M1 passed on this boot. The [process creation and last-thread termination increment](docs/development/linux-lifecycle.md) also passed on this boot. The [stable parent edge increment](docs/development/linux-ancestry.md) also passed including controlled reparenting. A [scoped regular-file open profile](docs/development/linux-files.md) passed the bounded lab increment. General file activity and cross-kernel coverage remain pending. A [scoped synchronous IP stream connect profile](docs/development/linux-network.md) passed on isolated IPv4 and IPv6 loopback. Broader network coverage remains pending. The [scoped credential commit profile](docs/development/linux-credentials.md) passed. The [scoped memory protection profile](docs/development/linux-memory.md) passed. The [kernel activity preflight](docs/development/linux-kernel-activity.md) verified no-op attachment at both module lifecycle hooks. Module load and unload event verification stays pending an explicitly approved disposable Ubuntu VM. The [IPC and UTS profiles](docs/development/linux-ipc-namespace.md) passed on this boot. Continue independent Layer 1 work. Cross-platform adapters, enforcement and deployment retain their separate gates.
