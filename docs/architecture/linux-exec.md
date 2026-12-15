# M1 · First Linux process execution sensor

**Design proposal only.** Target one authorized Ubuntu x86_64 lab boot. Audit successful image replacements through C eBPF, a shared ring and a foreground Go reader using cilium/ebpf. No implementation, installation or native run is authorized by this document.

## Observation boundary

Use the sched group and sched_process_exec tracepoint. In [upstream Linux 6.8](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c#L1700-L1743) it follows successful image loading. The [trace definition](https://github.com/torvalds/linux/blob/v6.8/include/trace/events/sched.h#L370-L395) includes old_pid, the old task ID. It cannot identify a parent. The event proves neither process birth nor execution of user code. A later nonzero exit still counts. A fork alone and a failed load produce no success record. Interpreter handling inside one successful kernel exec yields a single replacement. A later separate exec by that interpreter is another observation.

At approved preflight resolve the event by group and name on this boot, check the [live format and access](../../COMPATIBILITY.md) and confirm host PID and time namespace assumptions. No tracepoint payload offsets, filename, comm, arguments, environment, credentials or parent reads. No later process lookup. [Linux helpers](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/helpers.c#L163-L221) provide monotonic nanoseconds and the current TGID in the upper 32 bits of the PID/TGID result. Validate helper semantics against independent child observations.

Generate object BTF with Clang debug metadata. Inspect the ELF, map definitions, `.BTF` and any [CO-RE relocation records in `.BTF.ext`](https://docs.kernel.org/bpf/llvm_reloc.html#co-re-relocations) before load. The helper-only program needs no kernel field access. Apply [CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) when an approved field requires a compatible target type. Reject missing required types or failed relocations before attach. A relocation cannot establish field meaning or validate variable data.

## Tracepoint fields and privacy

The [owner's format and local BTF](../development/environment.md#owner-verified-tracepoint) describe the kernel trace record on the inspected system. The Go reader receives only the sensor's own record below. Never decode the ring sample as the tracepoint context or apply these observed kernel offsets to other builds.

- The event's `pid` comes from the executing task. The kernel saves `old_pid` before exec. A [non-leader thread can change ID](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c#L1068-L1083) during exec. Neither `old_pid` nor `common_pid` supplies a parent. Keep `process.ppid` unsupported and use the helper TGID for `process.pid`.
- Under [ADR 0004](../adr/0004-first-observation.md), leave `process.exec_filename` redacted at source. Never dereference the locator, copy the string or include it in diagnostics in M1.
- For a **separately approved future profile**, validate the target format, locator type, offset, width and byte order first. In this [Linux encoding](https://github.com/torvalds/linux/blob/v6.8/include/trace/stages/stage5_get_offsets.h), `__data_loc char[]` is an unsigned 32-bit descriptor. Its [low 16 bits](https://github.com/torvalds/linux/blob/master/include/trace/stages/stage3_trace_output.h#L11-L20) give the byte offset from the start of the trace record. The upper 16 give the byte count including the terminating NUL for this string. The word contains neither a pointer nor inline characters. Reject `__rel_loc` in this decoder because it uses a different offset base.
- Require a trusted bound for the actual source record. Check the entire locator before reading it. Require the offset to lie beyond the fixed fields and within the record, and a positive length no greater than the remaining bytes. Bound any copy by the approved cap and use verifier-safe access with checked results. Validate termination and encoding. On missing bounds, malformed data, truncation or failed reads, withhold the value and account for the reason. Never infer a canonical executable path. The 24-byte sensor sample cannot supply the source bound.

## Native ABI proposal

Little-endian, 24 bytes, 8-byte record alignment. Use fixed-width integers with natural alignment. Initialize all bytes, assert size and offsets in C, and compare with independent Go decoding and a known byte fixture. Native version and JSON version evolve separately.

| Byte offset | Width | Meaning and validation |
| --- | --- | --- |
| 0 | 2 | ABI version 1 only |
| 2 | 2 | Record size 24, must also match actual sample length |
| 4 | 4 | Flags, zero in version 1 |
| 8 | 8 | Unsigned monotonic capture nanoseconds, sampled at the hook |
| 16 | 4 | Host TGID, positive and representable as a positive Linux pid_t |
| 20 | 4 | Reserved, zero |

One ring per session. Start with 64 KiB of data and use a separate 4 KiB configuration only for the loss test on this 4096-byte-page host. Require a power of two and page alignment. [Linux 6.8](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/ringbuf.c#L380-L420) rounds each payload plus its [8-byte header](https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/bpf.h#L5988-L5995) to 8 bytes. Budget 32 bytes per proposed record before ring slack, metadata and mappings. Do not promise the nominal quotient as usable capacity.

Use a separate [per-CPU array](https://docs.kernel.org/bpf/map_array.html) with one preallocated key, initialized 64-bit counts for hits, reservation failures, native discards and submissions. Check lookup results and use safe increments. On a missing counter slot skip the observation and never dereference the missing slot. Verify array configuration and all possible CPU slots at startup and on final read. The same missing slot cannot count its own failure. Independent harness counts test that blind spot.

## Flow and failure handling

1. Validate audit mode, scope, budgets, metadata and supported output descriptors before attach. Review the immutable object, object license, map shapes and exact access. Disable persistent pinning. Check every load stage, create the reader and start bounded consumption before attaching. Keep a strong reference to the [tracepoint link](https://github.com/cilium/ebpf/blob/v0.22.0/link/tracepoint.go). Signal ready only with a live reader, valid counters and successful attachment. Unwind partial startup.
2. Count an accounted hook hit. Save time, attempt one constant-size [reservation](https://docs.kernel.org/bpf/ringbuf.html), count failure and return immediately on failure. On success initialize the record, validate the required identity and submit exactly once or discard and count the failure. Never block the workload or retry. Record order alone cannot establish causality.
3. Use one reader and one synchronous output path with one record in progress and no additional user event queue. Validate actual length before accessing fields, reject invalid layout or identity, and release borrowed storage before reuse. Normalize into the [event profile](events.md). Count invalid data. Fail visibly on a schema or ABI mismatch. Never log payloads. Rate-limit health separately.
4. For M1 use dedicated local output and diagnostic pipes, one writer per pipe, with a verified bounded write mechanism. Test the actual descriptors before attach. Reject unsupported sinks. Proposed per-line timeout is 250 ms including partial writes, capped by the remaining shutdown budget. [Go file deadlines](https://pkg.go.dev/os#File.SetWriteDeadline) are conditional and may return partial counts. Account for [SIGPIPE on stdout and stderr](https://pkg.go.dev/os/signal#hdr-SIGPIPE). Fatal write errors trigger cleanup and nonzero exit. Never replay a prefix or count an incomplete line as delivered. Use exit status if diagnostics fail.
5. On cancellation stop new production by detaching first. Keep reader and maps alive for a bounded drain. The proposed [v0.22.0 reader](https://github.com/cilium/ebpf/blob/v0.22.0/ringbuf/reader.go#L125-L207) supports Flush and ErrFlushed. A flush alone cannot prove quiescence. Require successful detach, drained records and reconciled final counters for a clean stop. Reserve time to interrupt reads, snapshot counters, close resources and join workers within five seconds total from signal. If any step fails, continue cleanup, report incomplete or unknown totals and return failure. Never substitute zeros.

The [verification plan](../../TEST_PLAN.md) defines complete accounting and controlled evidence. The weak points to test first are exact tracefs permissions, actual artifact loadability, namespace alignment, pipe cancellation and saturation recovery.
