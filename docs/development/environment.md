# Development host inspection • 2026-12-14 UTC

**Build and live verification blocked.** Checks ran as `helios` (UID 1000, no effective capabilities) with approved non-root access outside the failing [Codex command sandbox](codex-sandbox.md). The owner supplied the tracefs result separately. No live BPF probes, loads, installs, policy changes or sensor workloads. Recheck after changing boot, account or host.

| Item | Observation |
| --- | --- |
| Workspace | `/home/helios/Helios-EDR`, writable project root, Git 2.43.0, unborn master, 21 Markdown files at review start, zero commits and zero configured remotes |
| OS | Ubuntu 24.04.5 LTS, x86_64, running 6.8.0-151-generic, PREEMPT_DYNAMIC, little-endian, 4096-byte pages |
| CPU | Intel Celeron 847 @ 1.10 GHz, 1 socket, 2 physical cores, 1 thread each, CPUs 0–1 available |
| Memory | 7.6 GiB total, 6.7 GiB available, 4 GiB swap unused |
| Storage | ext4 on LVM, project and /tmp share root, 231 GiB total, 13 GiB used, 207 GiB available, 6% used |
| Native tools | cc and GCC 13.3.0, GNU Make 4.3, build-essential, linux-libc-dev, linux/bpf.h and arch asm/types.h present |
| Linux tools | bpftool v7.4.0 reports libbpf v1.4. Separate installed libbpf1 package 1.3.0. Headers and linux-tools for both 6.8.0-151 and -155. Only -151 observed running |
| Additional packages | libllvm18 18.1.3, libelf1t64 0.190, libbpfcc and bpfcc-tools 0.29.1 present. Runtime libraries and BCC tools do not supply the missing Clang and LLVM executables or libbpf development headers |
| BTF | `/sys/kernel/btf/vmlinux` readable, 6,119,306 bytes. Full file parsed with bpftool. Object relocations untested |
| Mounts | tracefs, debugfs and bpffs mounted. Both tracing mount roots inspected (`/sys/kernel/tracing` and `/sys/kernel/debug`) are root-owned mode 0700. UID 1000 was denied tracefs `id` and `format` and debugfs `format` |
| Security state | Effective capability mask zero, unprivileged_bpf_disabled=2, perf_event_paranoid=4, lockdown reports none, shell locked-memory limit 995088 KiB |

Both `/boot/config-6.8.0-151-generic` and the matching kernel build .config show the following CONFIG_ options enabled. The initial inspection also reported /proc/config.gz absent.

- BPF, BPF_SYSCALL, HAVE_EBPF_JIT, BPF_JIT, BPF_JIT_ALWAYS_ON, BPF_UNPRIV_DEFAULT_OFF and BPF_EVENTS.
- TRACEPOINTS, TRACING, EVENT_TRACING, FTRACE, PERF_EVENTS and KPROBE_EVENTS.
- DEBUG_INFO_BTF, DEBUG_INFO_BTF_MODULES, CGROUP_BPF and BPF_LSM. Build flags alone cannot establish runtime availability or authorization.

## Owner-verified tracepoint

The owner successfully read `/sys/kernel/tracing/events/sched/sched_process_exec/format` with sudo. The reported name was `sched_process_exec` and the observed ID was **323**. This is a record of that inspection only. The report did not include a boot identifier. Resolve the ID from `sched:sched_process_exec` on the running target for every attachment. Never copy this number or layout into the loader, schema or fallback configuration.

| Field | Type or representation | Offset (bytes) | Size (bytes) | Signedness |
| --- | --- | ---: | ---: | --- |
| `common_type` | Integer | 0 | 2 | Unsigned |
| `common_flags` | Integer | 2 | 1 | Unsigned |
| `common_preempt_count` | Integer | 3 | 1 | Unsigned |
| `common_pid` | Integer | 4 | 4 | Signed |
| `filename` | `__data_loc char[]` locator | 8 | 4 | Unsigned |
| `pid` | Integer | 12 | 4 | Signed |
| `old_pid` | Integer | 16 | 4 | Signed |

Only the locator occupies four bytes. The filename is dynamic. `old_pid` is the executing task's pre-exec ID, never PPID. See the [field handling rules](../architecture/linux-exec.md#tracepoint-fields-and-privacy). This read establishes metadata visibility for the owner. It grants no access to the future loader.

## Running kernel evidence

On `6.8.0-151-generic`, a bounded `bpftool btf dump file /sys/kernel/btf/vmlinux format raw` completed successfully. The file SHA-256 was `dfa00214f9f6fdabe416376d20467567e69f929db45cfe25bf60b8f71c536c2f`. The inspection used the file only. No map creation, feature probes or attachment.

- BTF shows an 8-byte `trace_entry` with members at bit offsets 0, 16, 24 and 32. In `trace_event_raw_sched_process_exec`, the `u32` locator and two `pid_t` fields start at bits 64, 96 and 128. The variable tail starts at bit 160. The 20-byte fixed part agrees with the supplied offsets. BTF does not verify the live event ID or total sample length.
- The matching build headers define the event in `include/trace/events/sched.h` and the locator in `include/trace/stages/stage{1_struct_define,3_trace_output,5_get_offsets}.h`. BTF also lists `perf_trace_sched_process_exec` and `trace_event_raw_event_sched_process_exec`.
- The headers and BTF list `BPF_PROG_TYPE_TRACEPOINT`, `BPF_MAP_TYPE_RINGBUF` and `BPF_MAP_TYPE_PERCPU_ARRAY`. BTF includes functions for `ringbuf_map_alloc`, `bpf_ringbuf_reserve`, `bpf_ringbuf_submit`, `bpf_ringbuf_discard`, `bpf_map_lookup_elem`, `bpf_ktime_get_ns` and `bpf_get_current_pid_tgid`. This is strong build evidence for the [BPF ring](https://docs.kernel.org/bpf/ringbuf.html). The generic tracing option `CONFIG_RING_BUFFER=y` alone would be insufficient.
- Runtime support remains unverified. [T4](../../TEST_PLAN.md) must exercise the actual maps, helper calls, verifier, reader, authorized link and cleanup. T5 and T7 must demonstrate delivery and loss. Keep authorization failures distinct from unsupported features.

## Verification scope

Rechecked OS release, running kernel, processor topology, memory, disk, page size, effective capabilities, limits, relevant policy files, mounts, kernel configs and read access. Inspected PATH, standard Go locations, versioned LLVM tool paths, header files, default user module cache, dpkg package status and tool versions. The shell had no GOPATH, GOMODCACHE or GOROOT override. No private caches outside those locations were inventoried. The initial report described an empty Git root before the documents were written. The current files are untracked.

The installed linux-libc-dev package is 6.8.0-155.155. Record the exact UAPI header inputs separately from the running -151 kernel. The -155 headers and tools do not demonstrate compatibility with another boot. Recheck after a reboot.

## Proposed dependency review

No downloads authorized. These are candidates. Recheck supported versions, provenance, signatures or checksums, package sizes and transitive changes with the owner before installation. Keep network fetches separate from local builds.

| Component | Local evidence | Why and when |
| --- | --- | --- |
| Go linux/amd64 | No go or gofmt on PATH. No standard Go install or matching dpkg entry found | Build, test, vet and run the collector. Propose a supported patched Go 1.27.x toolchain. Verify the exact release against [Go release history](https://go.dev/doc/devel/release) and [downloads](https://go.dev/dl/) |
| Clang and matching LLVM tools | No clang, llc, llvm-config, llvm-strip or llvm-objdump detected | Compile C with BPF target support and debug type metadata. The candidate [bpf2go generator](https://github.com/cilium/ebpf/blob/v0.22.0/cmd/bpf2go/main.go) uses llvm-strip by default. llvm-objdump is for inspection. Standalone llc and llvm-config are diagnostic tools, pending a demonstrated build need |
| libbpf-dev | bpf_helpers.h, bpf_helper_defs.h and bpf_core_read.h absent from /usr/include/bpf and /usr/local/include/bpf | Supply bpf_helpers.h for the planned header set. CO-RE macros are only needed if using relocatable kernel type access. Review actual header dependencies. No libbpf-based C user-space loader planned |
| cilium/ebpf and its bpf2go tool | bpf2go absent on PATH, no default user module cache match | Pin both together. Candidate [v0.22.0](https://github.com/cilium/ebpf/releases/tag/v0.22.0) declares [Go 1.25.0](https://github.com/cilium/ebpf/blob/v0.22.0/go.mod). Generator compiles and embeds objects and generates bindings. Go library manages maps, programs, links and ring reads |
| bpftool, kernel BTF, matching headers, Make | Present | Inspect BTF and derive reviewed type definitions if needed, supply platform definitions and repeatable build targets. Keep generation off deployment hosts |
| libelf-dev, pkg-config, pahole | libelf.h, pkg-config and pahole not found | The cached libbpf-dev candidate requires libelf-dev. pkg-config is for native library discovery. pahole can produce BTF from debug data. No independent need established for these tools in the planned Go workflow |

Exact version pins await approval. The module's Go directive specifies its minimum, independently of the Go release support window. Review the full dependency graph and generator separately. Before the first fetch, plan a reviewed local [Go toolchain](https://go.dev/doc/toolchain) with automatic toolchain downloads disabled, private module paths protected from public proxies, and a network-free repeat build from verified inputs. Avoid disclosing private module names in checks. No package refresh, download, installation or vulnerability clearance occurred.

See the [cilium/ebpf build guide](https://ebpf-go.dev/guides/getting-started/) for generation prerequisites. Revalidate against the pinned version. Do not follow example privilege or attachment choices automatically.

## Cached package estimates

An in-memory simulation used the existing Ubuntu package lists with recommends and suggests excluded. Each row is independent. The resolver reported no broken packages and only new additions. These estimates exclude Go modules, generated files and build caches. Recheck availability, signatures, security updates, full dependency graph and costs before requesting installation.

| Candidate group | New packages | Archive bytes | Added disk bytes |
| --- | ---: | ---: | ---: |
| clang-18 and llvm-18 `1:18.1.3-1ubuntu1` with libbpf-dev `1:1.3.0-2build2` | 13 | 30,283,856 | 149,440,512 |
| Alternative Go 1.26 toolchain and source `1.26.8-1~ubuntu0.24.04.2` | 2 | 45,768,242 | 235,895,808 |

- The first group also selected libclang-common-18-dev, libelf-dev, libgc1, libobjc-13-dev, libobjc4, libpfm4, libzstd-dev, llvm-18-linker-tools, llvm-18-runtime and zlib1g-dev. GNU readelf and objdump are present. After installation approval and setup, verify Clang's BPF target, versioned strip and disassembly tools and multiarch include path in an offline build.
- The default `golang-go` candidate (`2:1.22~2build1`) is below cilium/ebpf v0.22.0's Go 1.25.0 minimum. The cache also offered versioned Go 1.25 and 1.26 packages. No Go 1.27 candidate appeared in this query. Review a maintained patch release and its provenance before selecting a source. The cached `golang-github-cilium-ebpf-dev` is 0.11.0 and cannot supply the proposed version.
- Pin the module and generator together. The [v0.22.0 module](https://github.com/cilium/ebpf/blob/v0.22.0/go.mod) lists `golang.org/x/sys` v0.43.0. Actual build, test and generator graphs, checksums and [redistribution review](../../THIRD_PARTY_NOTICES.md) remain open.

## Unknowns and next checks

Confirm the exact approved build inputs and repeatability. Recheck the [native preflight](../../COMPATIBILITY.md) as the intended loader on the intended boot. A tracefs denial blocks this attachment path. Preserve sysctls and mount permissions. Recheck CPU, memory, disk and cooling under a bounded run. Use one build job and avoid continuous output to disk. No remote is configured. Hosting, backup arrangements and external visibility have not been assessed.


## Verified development run · 2026-12-15

The owner authorized development and bounded privileged lab operations. The preinstalled Ubuntu `clang-18`, `llvm-18`, `libbpf-dev` and bpftool were reused. Go 1.27.5 was installed from the official linux/amd64 archive into the regular development user's toolchain directory. The [Go release manifest](https://go.dev/dl/) supplied the matching SHA-256. No OS or kernel upgrade occurred.

The module and generator are both cilium/ebpf v0.22.0. Their published go.mod declares Go 1.25.0. x/sys v0.43.0 is a direct dependency. Build inputs and notable licenses are recorded in [third-party notices](../../THIRD_PARTY_NOTICES.md).

The running kernel again reported ID 323 and the same trace event format. Successful native load and delivery exercised the BTF, CO-RE, ring, counter map and BPF/perf capabilities. [Native evidence](linux-exec-m1.md) records the verified artifact and cases. Historical package and environment hypotheses above describe the earlier inspection only.
