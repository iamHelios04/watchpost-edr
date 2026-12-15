# Linux successful exec sensor

The Linux amd64 lab agent attaches a tracepoint program to `sched:sched_process_exec` through cilium/ebpf. Linux invokes this hook after successful image replacement. A single process may replace its image several times. See the [event definition](https://github.com/torvalds/linux/blob/v6.8/include/trace/events/sched.h#L375-L395) and [exec path](https://github.com/torvalds/linux/blob/v6.8/fs/exec.c).

The loader checks the running namespace scope, boot metadata, object digest and BTF before loading. It compares the event name and ID from the live tracefs files. The library resolves the ID by name when attaching. Detailed mode also validates the present tracepoint layout. A single generated object is embedded and a single reusable Go reader drains an unpinned ring. The optional reads remain inactive in the default profile. Both modes require kernel BTF because their shared object carries CO-RE relocations.

## Native record v2

The ABI is little-endian, aligned to 8 bytes, and 256 bytes wide. The C program zero-initializes the record. The independent Go decoder checks length, version, flags, ranges and minimal-mode bytes before normalization. Numeric zero is meaningful when a presence flag expressly permits it.

| Offset | Width | Field |
| ---: | ---: | --- |
| 0 | 8 | CLOCK_MONOTONIC capture time |
| 8 | 8 | Process start boottime when available |
| 16 | 4 | Host TGID |
| 20 | 4 | Event-time real parent host TGID |
| 24 | 4 | Real UID in the initial user namespace |
| 28 | 4 | Real GID in the initial user namespace |
| 32 | 2 | ABI version, 2 |
| 34 | 2 | Total bytes, 256 |
| 36 | 4 | Parent, credentials, comm, filename, start or over-limit filename flags |
| 40 | 16 | NUL-terminated task comm |
| 56 | 192 | NUL-terminated exec filename when available |
| 248 | 8 | Event-time parent group leader's start boottime when available |

The decoder also accepts the previous 248-byte ABI v1. The default profile leaves optional ABI fields empty.

## Tracepoint fields and privacy

The detailed profile reads the `__data_loc` locator as a 32-bit value. Its low half is the byte offset relative to the sample and its high half is the extent including the NUL terminator. On the verified layout the locator begins at byte 8 and dynamic data at byte 20. The C program requires this dynamic offset and a length between 2 and the destination capacity before reading. Files above the limit are omitted and counted. Invalid UTF-8, controls, missing NUL and helper failures produce explicit omission. A relative filename or script name retains the tracepoint's spelling and does not establish canonical executable identity. Linux specifies the locator in its [trace stage macros](https://github.com/torvalds/linux/blob/v6.8/include/trace/stages/stage3_trace_output.h).

The parent comes from CO-RE reads of `task_struct.real_parent.tgid`. The `old_pid` member is the pre-exec task ID and supplies no parent value. CO-RE also resolves real credentials and the task start timestamp. Task comm reflects the kernel's bounded 15-byte name. The default profile withholds process details at capture. Both modes exclude arguments and environment.

## Delivery and shutdown

The native ring defaults to 256 KiB. Reserves cannot wait for the reader. An independent per-CPU array counts hook hits, failed reservations and submissions. The reader tracks validation, normalization, complete writes and output failures with one in-progress event and no Go queue. Counters start at attachment and exclude events the BPF program never receives. In particular, the upstream [perf trace buffer](https://github.com/torvalds/linux/blob/v6.8/kernel/trace/trace_event_perf.c#L369-L387) can reject preparation before BPF is invoked.

Separate local pipes carry events and health. Nonblocking writes have deadlines. On a normal stop the agent detaches, attempts a two-second drain, aggregates all CPU counters and closes the reader, maps and program. Terminal health distinguishes reconciled counted loss from unresolved delivery. A complete write only establishes acceptance by the local pipe.
