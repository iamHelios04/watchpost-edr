# Event coverage registry

**Implemented event types: 0.** Track observable actions separately from planned investigations. Add entries with tests and measurements before declaring coverage.

| Attribute | First candidate |
| --- | --- |
| Event and source | process.exec on Linux, sched:sched_process_exec tracepoint |
| Meaning | Successful kernel image replacement. No guarantee that application code ran or exited successfully |
| Fields | [Draft profile](events.md) with event and session IDs, capture and receipt times, source and build, OS, architecture, host TGID, scope and missing-field reasons |
| Exclusions | Fork or clone alone, failed attempts, exit, names, paths, arguments, credentials, process lineage, file and network activity |
| Status | [Tracepoint metadata verified](../development/environment.md#owner-verified-tracepoint) on one Ubuntu lab system. No event captured or runtime coverage proven. Windows and macOS unmapped |
| Verification | [Tests T1–T9](../../TEST_PLAN.md) including repeated exec, scripts, failed exec, loss and cleanup |
| Cost | One bounded record per successful hook hit when capacity allows, plus counters. [24-byte payload](linux-exec.md) proposed, plus ring metadata and JSON serialization. CPU, actual bytes and latency unmeasured |

Process creation establishes a new task or process. An execution attempt requests a replacement and may fail. Successful execution replaces an image, commonly retaining the PID. Counting either forks or syscall entries as successful executions would corrupt process histories.
