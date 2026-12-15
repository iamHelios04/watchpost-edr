# Native adapters and the shared Go core

**Proposed boundaries.** Only the Linux experiment is in scope. No provider has been exercised. A shared event envelope allows comparisons while each native profile defines what actually happened.

## Ownership and portability

The composition root selects one native build. The shared Go core owns typed validation, identity, data minimization, cancellation, health aggregation and output. It depends on the [collector contract](sensor.md) and [schema](events.md). An adapter depends on those contracts and its platform APIs. Neither contract imports an adapter. Keep platform clocks, credentials, signals, handles, SDK types, generated bindings and native error codes out of shared interfaces. Apply privacy constraints before copying data from a provider, then validate again in the core.

Use [Go build constraints](https://pkg.go.dev/cmd/go#hdr-Build_constraints) for platform wiring, native tests and generated bindings. A directory name or BPF endianness tag alone does not restrict an import to Linux. Check the [generator constraints](https://github.com/cilium/ebpf/blob/v0.22.0/cmd/bpf2go/main.go) and target architecture explicitly. Require a portable core test with a synthetic adapter and no native SDK, plus dependency checks on supported build targets. Gate every support claim on native execution.

Callbacks copy only authorized fields before their lifetime ends, hand off through bounded queues and report local drops separately from provider losses. Keep permission and health state per provider. Where the OS needs a separate component, design a versioned, size-limited local protocol with peer authentication, reconnect and restart tests before building it. Do not force a Go runtime into every extension. No IPC in M1.

## Linux

A foreground Go loader owns the eBPF program, tracepoint link, maps and ring reader. Only a successful image change enters the [M1 profile](linux-exec.md). Hooks for fork, exit, file or network actions require independent evidence. Use [CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html) for suitable kernel type access if later needed. Record privilege failures, unsupported functions and unknown results separately.

## Windows

- Separate [ETW controller, provider and real-time consumer](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) responsibilities. Select a documented process provider, session type and minimum access on the chosen build. Check [session limits and privileges](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew). Never stop another application's session. Close only owned handles and sessions.
- Decode by provider, event descriptor, version and architecture with validated metadata such as [TDH](https://learn.microsoft.com/en-us/windows/win32/etw/retrieving-event-data-using-tdh). Distinguish subject and emitting process. In the [kernel process event family](https://learn.microsoft.com/en-us/windows/win32/etw/process-v2-typegroup1), start, end and existing-process enumeration have distinct meanings. Map creation to a separate future profile. Never count rundown as a new launch or infer Linux image replacement.
- Expose session loss statistics and consumer drops independently. Test unavailable metadata, access denial, collisions, stale sessions, version changes and recovery. Treat [Windows Event Log](https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log) as a separate optional source with channel permissions, bookmarks, gaps and duplicate handling. ETW monitoring grants no prevention capability.

## macOS

- Start with an [Endpoint Security](https://developer.apple.com/documentation/endpointsecurity) native client and [exec notifications](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_exec). Distinguish the actor from the exec target. Verify message version and callback ownership before reading fields. Track [per-type](https://developer.apple.com/documentation/endpointsecurity/es_message_t/seq_num) and [client-wide](https://developer.apple.com/documentation/endpointsecurity/es_message_t/global_seq_num) gaps where available. These overlap and must not be added together. Reset scope on client recreation.
- Plan for the [Apple-granted entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client), signed packaging, activation, privacy approval including Full Disk Access as applicable, and [native deployment checks](https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security). Test denial, revocation, restart, muting and event gaps. Authorization events require a future approved design for deadlines, local decisions and failure behavior. No remote dependency on that path.
- [Network Extension](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) requires separate provider selection, entitlements, deployment and tests. Verify whether an authorized metadata-only design is possible for each target. Respect [content filter isolation](https://developer.apple.com/documentation/networkextension/content-filter-providers). Never assume access to user content or permission to forward it to the agent. Defer any blocking capability.

Before adding any platform, specify supported OS and SDK versions, signing and uninstall procedures, privileges, data scope, observed loss semantics, resource budgets and negative tests in the [compatibility matrix](../../COMPATIBILITY.md).
