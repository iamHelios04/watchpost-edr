# Common event contract • draft 0.2

One UTF-8 JSON object per LF-terminated line. A portable envelope carries identity, receipt time, host and provenance. The Linux exec profile represents successful image replacement. Process creation, exit, snapshots, findings and authorization decisions have independent meanings and need separate profiles.

| Field | Contract |
| --- | --- |
| schema_version | Producers emit "0.2". Readers validate the numeric major and minor independently of the native ABI |
| event_id, session_id | Canonical lowercase UUIDv4. An event receives a new ID on normalization and retains it on replay. A fresh session receives a new session ID |
| category, type, action, outcome | process, process.exec, exec, success. The application exit value is independent |
| source, sensor_version | linux.sched.sched_process_exec and the SHA-256 of the running user-space binary |
| observed_at | UTC RFC3339Nano receipt time, encoded with Z. Receipt time can jump |
| time.monotonic_ns | Canonical uint64 decimal string. Preserve precision. The paired descriptors are CLOCK_MONOTONIC and monotonic_only |
| host.os, host.arch | linux and amd64 for this profile |
| host.endpoint_id | Operator-provisioned UUIDv4 for the local endpoint. Required from the 0.2 lab producer. Earlier minimal records may omit it |
| process.pid | Host TGID as an integer from 1 through 2147483647 |
| extensions.linux.version, extensions.linux.pid_scope | "1" and initial_pid_namespace |
| field_status | Map from optional field path to reason when the field is absent |

## Opt-in process lifecycle profiles

Format 0.3 adds `process.create` and `process.exit`. A creation uses action create, outcome success and source `linux.sched.sched_process_fork`. An exit uses action exit, outcome observed and source `linux.taskstats_exit`. Observed refers to the last-thread exit path and supplies no application status. Lifecycle events supply the group-scoped process key when available and exclude executable details. Minimized exec still uses 0.2. Creation and detailed exec may use 0.4 to carry the optional stable parent key. Readers must understand the new profile to interpret it. See [lifecycle sources](linux-lifecycle.md).

## Scoped file profile

Format 0.5 adds category file, type file.open, action open, outcome success and source linux.vfs.do_filp_open. The event identifies the observed successful regular-file object open in the named kernel helper. File data includes the inode as a canonical decimal string, device major and minor numbers, and access as read, write or read_write. The cgroup ID is a canonical decimal string under extensions.linux. Neither the cgroup name nor file path is captured. See [native file scope](../development/linux-files.md).

## Scoped network profile

Format 0.6 adds category network, type network.connect, action connect, outcome success and source linux.inet_stream_connect. The record carries the canonical numeric IPv4 or IPv6 spelling of the kernel sockaddr captured at helper return, peer port and optional IPv6 scope ID. It identifies the current process and the configured cgroup at capture. No connection payload is captured. See [stream connect evidence](../development/linux-network.md).

## Scoped credential profile

Format 0.7 adds process.credential_commit with action commit_credentials and outcome observed. The credentials object carries before and next numeric values at the commit boundary. The profile reports the task's cgroup and process lifetime key when available. [Native evidence](../development/linux-credentials.md)

## Scoped memory profile

Format 0.8 adds memory.protect with category memory, action protect and outcome success. The requested protection bitmask and length describe the original request. [Native evidence](../development/linux-memory.md)

## Scoped IPC, UTS and kernel lifecycle profiles

Format 0.9 adds ipc.socketpair for successful AF_UNIX socketpair creation, namespace.uts_create for successful unshare requests that create a UTS namespace, and kernel.module_lifecycle for formation and teardown hook observations. The IPC profile carries the socket type. The namespace profile carries the resulting UTS inode. The module profile carries an optional bounded module name and uses outcome observed. Formation is sampled before initialization and teardown marks entry to resource cleanup. Positive module event verification remains pending.

## Process details

| Optional field | Source and bounds |
| --- | --- |
| process.ppid | Real parent host TGID sampled at exec, only when the BPF read succeeded. Zero is a valid kernel value for absence of a userspace parent |
| process.entity_id | SHA-256 of the endpoint UUID, kernel boot UUID, host TGID and kernel start boottime. Scope is the same endpoint and boot. Neither parent identity nor lifecycle completeness follows from this key |
| process.parent_entity_id | In 0.4, the event-time real parent's process key using its host TGID and group leader start boottime. Missing or inconclusive correlation has status unavailable. |
| process.name | Kernel task comm, up to 15 UTF-8 bytes |
| process.exec_filename | Tracepoint filename, up to 191 UTF-8 bytes. It may be a relative spelling, script or descriptor name. Unsafe or over-limit text is omitted |
| user.uid, user.gid | Real numeric credentials in the initial user namespace. Both are present when known. Zero is valid. extensions.linux.user_scope is initial_user_namespace_real |

Each optional leaf in the profile has either a value or a status. Reasons are unsupported, unavailable, unknown and redacted. The default profile supplies unsupported for PPID and redacted for deliberately withheld detail fields. With detailed collection, a failed read or omitted text is unavailable. Empty strings and explicit null are invalid. Arguments, environment and file contents are outside the profile.

A later UTC occurrence estimate would need clock calibration, bounded uncertainty and a quality label. Keep time comparisons within a known session and verified clock domain. A later enrollment contract must define endpoint identity; the local UUID is an operator value.

## Bounds and evolution

Encoded limit is 4096 bytes including LF. Accept at most eight nested objects, 64 keys per object, 128 bytes per key and 256 UTF-8 bytes per string. Keys use lowercase ASCII letters, digits, underscore and period. Require unique decoded keys, valid UTF-8, paired Unicode surrogate escapes and bounded unsigned integer syntax. Reject arrays except for the registered group-ID prefix, which accepts at most four unsigned 32-bit integers. Reject explicit null, ambiguous aliases, embedded controls and trailing objects. Ignore validated additive fields from compatible minor versions. Validate known fields and extension versions before use.

Same-major versions preserve required fields, units, enums and prior semantics. Readers preserve source IDs and omit data absent in earlier minor versions. Future consumers need versioned fixtures and an agreed migration and retirement policy. Format compatibility does not imply native Windows or macOS support.

Use [OCSF Process Activity](https://github.com/ocsf/ocsf-schema/blob/main/events/system/process_activity.json) and [ECS event fields](https://www.elastic.co/guide/en/ecs/current/ecs-event.html) as mapping references. Test mappings before claiming interoperability.

## Linux lifecycle and file I/O additions

Schema 0.10 process.exit can include process.termination with exactly one of code (0–255) or signal (1–64). The optional field has an explicit unavailable status when the kernel read cannot establish a result. The group termination observation uses the group exit status selected at taskstats_exit with the group leader status as a fallback. It does not establish dump creation. Historical 0.3 exit events remain readable.

Schema 0.11 defines file.read and file.write from a positive synchronous scalar VFS return. The operation carries the existing file device and inode fields with access equal to the operation direction. Zero-byte and failed calls do not emit these new types. The cgroup field reflects the current cgroup at return. Paths, data, offsets and byte counts are omitted. The default file.open output keeps schema 0.5.

Schema 0.12 defines namespace.net_create from a successful CLONE_NEWNET unshare. The payload contains the resulting network namespace inode. The new opt-in scope is independent from UTS creation and never applies to clone, setns, names, network traffic or container identity.

Schema 0.13 defines ipc.pipe for a successful do_pipe2 return in an explicitly selected cgroup. It carries the scoped process identity and capture time. Failed allocation and failed user copy do not emit ipc.pipe. Pipe descriptor numbers, flags and payloads are omitted. The socketpair profile remains separately selectable. [Linux pipe implementation](https://github.com/torvalds/linux/blob/v6.8/fs/pipe.c)

Credential schema 0.14 requires both snapshots to include details with numeric saved_uid, saved_gid, filesystem_uid and filesystem_gid and canonical decimal ambient_caps, inheritable_caps and bounding_caps. A transition can affect only these fields. Older credential JSON retains the 0.7 shape. See [credential evidence](../development/linux-credentials.md).

Schema 0.15 adds network.connect_result in the optional network results profile. See [network evidence](../development/linux-network.md) for the return-code mapping and scope.

### Linux syscall results, schema 0.16

Opt in with `-syscall-cgroup helios-lab-UUID`, signed settings field `syscalls`, or `-durable-syscall-results` alongside `-durable-mixed-cgroup`. This option adds scoped events to the existing process feed. The 49 named [operations](../../schema/events/syscall.go) use [Linux exit tracepoints](https://github.com/torvalds/linux/blob/v6.8/kernel/trace/trace_syscalls.c) with distinct [attachment cookies](https://pkg.go.dev/github.com/cilium/ebpf/link#TracepointOptions). On partial attach failure the loader closes all attached links and fails startup. The shared ring and counters retain aggregate loss semantics.

`system.syscall_result` carries the operation in `syscall.name` and in `action`. A negative return in [-4095,-1] is encoded as its magnitude in `syscall.negative_return`. Other return values are suppressed. Negative magnitudes from 512 onward and setfsuid/setfsgid yield observed because of kernel restart codes and previous-ID semantics. Success denotes a nonnegative syscall return. Partial I/O, asynchronous completion and effective state changes require separate evidence. Never derive protocol, object identity, privilege change, module lifecycle or container ownership from a syscall name alone. No syscall arguments are captured.

## 2026-12-22 • Linux development build

Optional JSON 0.17 types are file.operation, network.socket, ipc.unix_socket, process.credential_context, memory.mapping and namespace.switch. Tag, phase, hook and action must agree. An entry observation cannot establish a successful syscall. Preserve the original event ID and exact serialized bytes during retry. See [field semantics](../development/linux-service-implementation.md).

### 2026-12-22 • Service follow-up

[Schema 0.18](../development/linux-service-followup.md) adds scoped evidence, extended syscall classifications and optional operator-signed workload attribution. Parent snapshots observe leader exit entry independently of group termination. Group prefixes explicitly report truncation. Existing capture time and acknowledgment identity are preserved.

### Linux schema 0.19

`network.tcp_flow` carries the Linux socket cookie, opening monotonic timestamp and previous and requested TCP states. Group observations by endpoint, boot, cookie and opening timestamp. The process identity and cgroup belong to the opener, including transitions later driven by the kernel. Opening is the observed CLOSE to SYN_SENT transition. The event outcome is observed. Connect outcomes and application transfers retain their own event types. No addresses, ports, packet contents or socket pointers are exported by this profile. [Linux IPv4 opening path](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/tcp_ipv4.c) and [IPv6 opening path](https://github.com/torvalds/linux/blob/v6.8/net/ipv6/tcp_ipv6.c).

`namespace.switch` adds optional cgroup, PID-for-children, current time and time-for-children namespace inodes. Missing inodes are omitted. The PID-for-children field refers to the incoming nsproxy and the namespace used by later children. The record remains a switch-entry observation. Older namespace records keep their original schema and fields. [Linux nsproxy layout](https://github.com/torvalds/linux/blob/v6.8/include/linux/nsproxy.h).
