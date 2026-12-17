# Linux process creation and termination

The `-process-lifecycle` lab option adds two event profiles to the audit stream. The default agent retains exec-only collection. The hooks use the same bounded ring and per-CPU accounting as exec.

- Creation uses the `sched_process_fork` raw tracepoint. CO-RE compares the child's TID and TGID and records only a new process leader. The observed real parent supplies the host PPID when readable. A failed exec can occur in a successfully created process and produces no exec event. [Linux fork hook](https://github.com/torvalds/linux/blob/v6.8/include/trace/events/sched.h#L346-L369)
- Termination uses fentry at `taskstats_exit` on the verified kernel. The hook receives Linux's `group_dead` decision from the decrement of the live thread count. It records exactly the qualifying last-thread termination path in the controlled cases. The process may still be releasing resources. Version 3 exports a validated exit code or fatal signal when available, with an explicit missing status otherwise. [Linux exit ordering](https://github.com/torvalds/linux/blob/v6.8/kernel/exit.c#L779-L810)

The group leader's boot-relative start time and host TGID provide the same process key as detailed exec, including when a worker is the last thread. Fork and exit remain separate profile types. A process alive when attachment starts can produce an exit without an observed creation. Linux cgroup, namespace, reparent and host reboot histories remain outside this increment.

Target BTF must expose both verified hook signatures. The loader sets up object maps before attaching and unwinds partial lifecycle startup before returning a failure. New events share the reader, output, bounded shutdown and optional latency measurement. Thread-only callbacks do not count as process hook hits. A required process-identity read failure increments native discarded, independently of ring reservation failure. Terminal reconciliation includes this new counter.

The lifecycle option observes bounded host-wide PID, PPID and pseudonymous process identity. It collects no new path, command argument, environment, credential or file data. It enables no response actions.

### Minimal execution ancestry

Use `-process-lifecycle -process-ancestry` or signed settings lifecycle and ancestry together. The durable equivalent is `-durable-lifecycle -durable-ancestry`. The optional mode includes process and real-parent identity on execution using schema 0.4, without reading filename, comm or credentials. Detailed exec and minimal ancestry are mutually exclusive. The supervisor rejects unexpected detailed exec fields. The mixed guest witness requires consistent identities across capture and replay and independently compares parent PID. History after retention or a collection gap is still incomplete.
