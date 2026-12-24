# Linux scoped stream connect evidence • 2026-12-15

The opt-in `-network-cgroup` lab scope uses an existing non-root path under cgroup v2. The collector opens the scope before loading and filters exact cgroup membership before reading socket metadata. The audit source is fexit on `inet_stream_connect` with a zero return. The event describes the IPv4 or IPv6 address and port in the helper's kernel sockaddr at return. It does not establish application communication, a canonical remote after address rewriting, or a later async result. The source includes a stable process key where readable. There is no DNS, packet, connection-content or enforcement path. [Linux stream connect source](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/af_inet.c)

The version 0.6 profile emits `network.connect` with success for the observed helper result. IPv6 records may carry a numeric scope ID. IPv4 address padding and all reserved bytes are validated. Error and nonblocking in-progress returns fall outside this profile. The current ABI expects full IPv4 and IPv6 sockaddr structures and counts unavailable eligible metadata as a native discard.

## Native results

Ubuntu 24.04.5 amd64, kernel 6.8.0-151-generic. Binary SHA-256 `e5c6e6edd1d9f288d7331c9d7eabecf08fdfd5ddbd11e94023cbcbb5fa21ef93`. Network object SHA-256 `95e129e3ce7111cc2b9ea91d9c24ae9a06db3f068534d66d458255663e5b4269`. The harness ran in a temporary network namespace with only loopback enabled. It attached after independently inspecting BTF and moved only a synthetic child into the cgroup.

Both successful stream connections arrived with independently verified IPv4 and IPv6 endpoints, address families, ports, child PID, scope and success. The refused connection, UDP connect and successful connection outside the cgroup did not produce network events. Two hits and writes reconciled with zero reservation failures and zero discards. Peak collector RSS was 39,907,328 bytes during the short test. Shutdown took 0.230s and kernel program, map and link cleanup was verified. The harness removed the cgroup when its synthetic child exited.

Native evidence is limited to these scoped synchronous stream operations. Accept, asynchronous completion, datagrams, listening state, packet flows, broad workload performance and other kernels remain open.

## Optional connection results

Add -network-results to the existing explicit -network-cgroup profile. Signed configurations use network_results. The opt-in fexit program records negative inet_stream_connect return values as positive Linux codes in network.linux_errno. Schema 0.15 uses network.connect_result with pending for EINPROGRESS and EALREADY, failure for selected definitive errors, and observed for other negative hook results. Pending does not establish a final connection. Ordinary successful records retain schema 0.6. No packet data is read.

The generated object matched SHA-256 2afddcb74aaa2d048d4c30b55884e4267c034495170631aecdcc16eab2017b07 twice. Local synthetic classification, disabled-profile denial, bounds, round trips and offline relocation passed. Run linux_network.py with and without --results in the guest. Native verification is pending.

### Optional active-open flow observation

Select `-tcp-flow-cgroup NAME` for a foreground lab collector, or `-durable-tcp-flow` with the dedicated durable mixed cgroup. BTF must expose the expected TCP state function and the verifier must permit the tracing socket-cookie helper. Active opens reserve one of 2,048 tracked socket entries until a CLOSE transition or cleanup. Ring saturation and failed origin storage use existing counters. Correlate transfer records by cookie within one endpoint boot and require the capture time to fall inside the observed opening interval before assigning a transfer to that epoch. Native execution and overhead are pending. [Wire semantics](../architecture/events.md#linux-schema-019)
