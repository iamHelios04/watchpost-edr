# Watchpost EDR

**Linux endpoint monitoring, ingestion and detection · Private development repository**

[Start here for current lab use, where we stopped and the remaining enterprise work](HANDOFF.md)

Watchpost EDR records security-relevant activity on a Linux computer. It can show when a program started, which process launched it, and, with the right sensors enabled, which files and network connections it used. When delivery is interrupted, the durable service can keep encrypted records on the computer and retry later.

EDR stands for **Endpoint Detection and Response**. The Linux agent observes activity without blocking it. The [Layer 2 receiver](docs/development/layer2-private-lan.md) can store authenticated events from a lab VM. The [Layer 3 detection engine](docs/development/layer3-detection.md) scans encrypted endpoint snapshots and reports five versioned rules with links through source event IDs. [Layer 4 behavioral analysis](docs/development/layer4-behavior.md) compares later activity against a reviewed endpoint baseline and measures what it adds to the rule findings. Open either kind of finding with the [Layer 6 investigation workflow](docs/development/layer6-investigation.md) to inspect its timeline, observed ancestry and original events. [Layer 7 task governance](docs/development/layer7-governance.md) reviews signed task assignments against observed Linux process, file and connect activity.

[How it works](#how-it-works) · [Event example](#reading-an-event) · [Sensor coverage](#what-the-agent-observes) · [Offline delivery](#offline-delivery) · [Build](#build-locally) · [Test evidence](#what-has-been-verified) · [Repository guide](#repository-guide)

> **Why do the commands say HELIOS?** HELIOS is the original engineering name. The Go module, binaries, service units and older documents still use `helios`. The commands below use the names in the source tree.

[Live Linux task review](docs/development/layer7-live.md) follows an approved worker and its descendants, records selected Codex app-server permissions through a cooperating client and supports verified relay retries.

[Layer 8 security console](docs/development/layer8-console.md) provides a private browser dashboard for tenant-scoped alerts, endpoint health samples, case timelines, AI governance, policy decisions, operator access and audit history. [Console operations](docs/development/layer8-operations.md) covers SSO, temporary support, signed trust delivery, audit forwarding and recovery. [Linux fleet operations](docs/development/layer8-fleet.md) covers canary upgrades, rollback, retirement and the private service templates. Run `make verify test-console-operations` as an unprivileged user to check the local workflow.

## How it works

Imagine a shell starts a program that opens a file and connects to a server. With the relevant profiles enabled, Watchpost can record separate observations for each step. An investigator can follow the process identity across those records and see which operations succeeded.

```mermaid
flowchart TD
    A["A shell launches a program"] --> B["Linux kernel hooks"]
    B --> C["C eBPF sensors collect selected metadata"]
    C --> D["Bounded ring buffer in memory"]
    D --> E["Go agent decodes and validates each record"]
    E --> F["Event stream · one JSON object per line"]
    E --> G["Health stream · readiness, errors and loss counts"]
    F --> H["Foreground run · local reader"]
    F --> I["Durable service · supervisor checks scope and identity"]
    I --> J["Encrypted queue on disk"]
    J --> K["Optional sender"]
    K --> L["Authenticated lab receiver"]
```

1. **Observe.** Small C programs run at selected Linux kernel hooks using eBPF. The default sensor observes successful program execution. The agent uses existing Linux kernel facilities without installing a custom kernel module.
2. **Move records into user space.** A ring buffer is a fixed area of memory shared with the reader. If the sensor cannot reserve space, it counts the failure. An event lost here never reaches disk.
3. **Validate.** The Go reader checks the native record layout, converts it into a versioned event and validates the fields. A new event gets a unique ID that stays with it through delivery retries.
4. **Choose the output path.** A foreground run sends events and health to separate local pipes. In durable mode, the supervisor also checks the endpoint, session and approved collection scope before saving each event.
5. **Track gaps.** Health reports distinguish kernel drops, output failures, pending records and interrupted collection. A running service can still have a delivery backlog.

The [architecture](ARCHITECTURE.md) describes the component boundaries. The [Linux execution design](docs/architecture/linux-exec.md) explains the kernel hook, record layout and reader.

## Reading an event

A running process can load a new program and keep its process ID. Linux calls this operation `exec`. A successful `process.exec` tells us that Linux loaded the new program. The program can still fail later.

This **synthetic excerpt** shows selected fields from the [compatibility fixture](schema/events/testdata/compat/additive-exec.ndjson). The agent writes each complete event on one line. This example is expanded for reading.

```json
{
  "event_id": "c47bfb2e-83dc-4770-822e-0bec5354f702",
  "session_id": "9ab95b60-2cd9-4408-8ade-7dccc2dcb0ee",
  "type": "process.exec",
  "outcome": "success",
  "source": "linux.sched.sched_process_exec",
  "observed_at": "2026-12-10T00:00:00Z",
  "host": {
    "os": "linux",
    "arch": "amd64",
    "endpoint_id": "dbb7d79b-bc66-4594-8478-200ea25fac09"
  },
  "process": { "pid": 42 },
  "field_status": {
    "process.name": "redacted",
    "process.exec_filename": "redacted"
  }
}
```

| Question | How to read the record |
| --- | --- |
| Which computer produced it? | `host.endpoint_id` identifies the endpoint provisioned by the operator. |
| Is this a retry? | Compare `event_id` and the exact event bytes. A retry preserves both. A new collection run gets a new `session_id`. |
| When did it happen? | `observed_at` is the agent's UTC receipt time. A full record also carries a monotonic kernel timestamp for ordering within a boot. |
| Which process was involved? | `process.pid` is the host process ID. Linux can reuse it. When available, `process.entity_id` distinguishes process lifetimes and `parent_entity_id` links an observed parent. |
| Why is the name missing? | `field_status` gives the reason. Here the profile deliberately excluded the name and filename. |

### One process can generate several events

```mermaid
sequenceDiagram
    participant S as Parent shell
    participant P as Child process
    participant A as Watchpost agent
    S->>P: Create child with PID 42
    P-->>A: process.create
    P->>P: Load a program with exec
    P-->>A: process.exec for PID 42
    P->>P: Open a regular file
    P-->>A: file.open
    P->>P: Connect to a peer
    P-->>A: network.connect
    P-->>A: process.exit when the last thread exits
```

This example assumes lifecycle, file and network collection are enabled and the child is in the selected workload. The agent emits a successful exec event only after the kernel loads a program. A child can also exit without ever calling `exec`. Counting program launches, new processes and total events therefore gives different numbers.

## What the agent observes

The default foreground profile monitors successful execution across the host and minimizes identifying details. Additional profiles require explicit selection. Many use a Linux **cgroup v2**, a kernel-managed group of processes, to limit collection to a particular workload.

| Area | Examples of available observations | Scope and interpretation |
| --- | --- | --- |
| [Program execution](docs/development/linux-exec-m1.md) | Successful image replacement, host PID, source and time | Default. The optional details profile adds the task name, tracepoint filename, real UID and GID, and parent information where available. |
| [Process lifecycle](docs/development/linux-lifecycle.md) and [ancestry](docs/development/linux-ancestry.md) | Creation, last-thread exit, process identity and parent links | Optional host-wide observations. Gaps can leave a chain incomplete. |
| [Files](docs/development/linux-files.md) | Regular-file opens, access mode, device, inode, selected transfers and changes | Scoped metadata. The file-open profile excludes file contents and paths. |
| [Network](docs/development/linux-network.md) | IPv4 and IPv6 connections, selected TCP and UDP operations, outbound TCP state changes | Scoped. A connect result, a later state change and a transfer count describe different facts. Complete traffic reconstruction is outside current coverage. |
| [Credentials](docs/development/linux-credentials.md) and [memory](docs/development/linux-memory.md) | Numeric identity changes, capability information, mappings and protection changes | Selected transitions and operation results. A change alone does not establish malicious intent. |
| [Kernel activity](docs/development/linux-kernel-activity.md) | Module formation and teardown, selected BPF checks | The [disposable VM run](docs/development/linux-acceptance-2026-12-23.md) used a temporary test module solely to generate known activity. |
| [Interprocess communication](docs/development/linux-ipc-namespace.md) | UNIX sockets, socket pairs, pipes, FIFOs and selected shared-memory activity | Observations describe communication mechanisms. Message contents stay outside collection. |
| [Namespaces and workloads](docs/development/linux-service-followup.md) | Namespace creation, switches, namespace identifiers and cgroup scope | Operator-supplied workload labels have a different origin from kernel observations. Full container discovery remains open. |

For exact event names, fields and version rules, see the [event contract](docs/architecture/events.md) and [Go schema](schema/events). The [completion audit](docs/development/linux-layer1-completion-audit.md) records which combinations have native evidence.

## Offline delivery

The **spool** is an encrypted queue of events waiting for delivery. The standard durable service stores events locally. An explicitly configured lab sender can deliver them over HTTPS to a loopback or authorized private LAN receiver.

**When does it send?** Each successful append wakes the sender. One worker reads the oldest pending event and sends it as soon as it can. It can send a single event even when the queue is almost empty. While it waits for a reply, the collector can keep saving new events.

```mermaid
sequenceDiagram
    participant C as Collector
    participant Q as Encrypted spool
    participant W as Sender
    participant R as Local test receiver
    C->>Q: Save event A and sync file and directory
    Q-->>W: Pending event available
    W->>R: Send A
    R--xW: Receiver unavailable or reply lost
    Note over Q,W: A stays on disk during retry delay
    C->>Q: Save event B while A is pending
    W->>R: Retry A with the same ID and bytes
    R->>R: Save A or recognize an identical copy
    R-->>W: Return event ID and SHA-256 digest
    W->>Q: Verify receipt and retire A
    W->>R: Send B
```

- **Saved locally** means the encrypted event file and its directory entry have both been synchronized. The service reopens the queue with its key and checks the endpoint identity before resuming.
- **Acknowledged** means the authenticated peer returned a receipt matching the event ID and digest of the exact bytes sent. The receiver must commit the event before replying. A lost reply can cause a repeat delivery, so the receiver must recognize identical copies and reject conflicting ones.
- **Retired** means the sender removed the acknowledged record from the live queue and synchronized the directory. A record may still be pending locally after the receiver has saved it.
- **Interrupted capture** means some activity may never have reached the queue. Replaying every saved record cannot establish what happened during that gap.

### How much time can the queue cover?

| Resource | Default | Upper bound or behavior |
| --- | --- | --- |
| Kernel ring buffer | 256 KiB | Short-lived memory. Reservation failures are counted. |
| Optional user-space queue | Off | Up to 64 lines. Flushes when full, at the 40 ms threshold or during shutdown. |
| Durable record count | 4,096 events | 50,000 events |
| Durable encrypted data | 16 MiB | 1 GiB of ciphertext. Filesystem allocation and metadata take additional space. |
| Durable service age limit | 7 days | An expired record blocks normal replay and requires review. |

For example, at **5 total events per second**, two hours offline produces **36,000 events**. At an assumed 1 KiB of ciphertext each, that is about **35.2 MiB** before filesystem overhead. Both default limits would need to increase for that workload. The count limit alone would stop an empty default queue after about **13 minutes 39 seconds**. Enabling additional sensors can increase the rate substantially.

The first applicable limit wins. When storage refuses a write, the durable collector stops the session, keeps the existing backlog and reports the failure. Free disk space alone cannot override a configured record limit. See [storage limits and recovery](docs/development/offline-spool.md) and the [sender implementation](internal/delivery/drain_linux.go).

## Set up the lab in simple steps

This setup is for a private Ubuntu lab. You need the Ubuntu development server, the disposable Ubuntu VM, and a Mac or other computer for viewing the dashboard. The standard dashboard starts with sample data. Real VM events appear only after the Linux lab collector is connected.

### 1. Get the code on the Ubuntu development server

The repository is private, so first sign in to GitHub with an account that has access. On the development server, use a normal Linux account and run:

```sh
git clone https://github.com/iamHelios04/watchpost-edr.git
cd watchpost-edr
```

If you already have a checkout, update it with `git pull`.

### 2. Build the lab programs

Install the documented Go version and GNU Make from the [build instructions](#build-locally). Then run:

```sh
go version
GOTOOLCHAIN=local go mod download
GOTOOLCHAIN=local go mod verify
make verify build-lab build-receiver
```

The programs in `build/` include the Linux agent and the private lab receiver. Build them on the Linux development server. The lab receiver and test service are not a one-command production installer.

### 3. Prepare the disposable Ubuntu VM

Power on only the authorized test VM. Check its Ubuntu version, kernel, snapshot, SSH host key and sudo access using the [VM runbook](docs/development/linux-virtualbox-acceptance.md). Install and run the signed, temporary lab service by following that runbook. Keep testing on the VM. Do not run the service installation, reboot or module tests on a regular computer.

### 4. See real events on a Mac

The developer server starts a private, read-only event view when the VM collector and relay are configured. For the enrolled operator dashboard, connect your Mac to the development server's SSH account and forward only the local browser port. Replace `DEVELOPMENT_SERVER` with its address:

```sh
ssh -N -T -L 127.0.0.1:9443:127.0.0.1:9443 helios@DEVELOPMENT_SERVER
```

While the tunnel is open, visit `https://127.0.0.1:9443/` in the browser. The console requires an enrolled client certificate and operator sign-in. The certificate and passphrase must come from the private enrollment setup. Do not copy the private key into this repository or paste it into chat. Follow [console enrollment](docs/development/layer8-console.md) and [live VM viewing](docs/development/linux-live-view.md) before using the command.

The separate owner-only lab viewer uses a Unix socket. If that viewer is running on the development server, forward its socket to a local browser port with:

```sh
ssh -N -T -L 127.0.0.1:8787:/home/helios/Helios-EDR/build/vm-live.lwa0UPTv/view.sock helios@DEVELOPMENT_SERVER
```

Then open `http://127.0.0.1:8787/` on the Mac. The socket path is temporary and can change when the lab viewer restarts. Use the current path shown by the launcher. This single-user view does not ask for a browser certificate. Keep the SSH tunnel open while viewing. The Unix socket view uses the SSH account as its access control.

### 5. Understand where the events are

```mermaid
flowchart LR
    VM[Ubuntu test VM] -->|capture| S[encrypted local spool]
    S -->|deliver and retry| R[lab receiver on development server]
    R -->|authorized review| D[operator dashboard]
    VM -.->|optional lab view| V[private live viewer]
```

While the receiver is offline, the VM keeps encrypted, bounded events in its local spool and retries delivery after reconnection. A record is retired only after the receiver confirms the same event ID and event bytes. The optional live viewer reads the events sent to that viewer and keeps its own optional encrypted history. That history does not prove server delivery. The main receiver store and the VM spool are separate. See [offline storage and limits](#offline-delivery).

### Before using the lab

The VM and receiver examples require private certificates, tenant and endpoint IDs, protected keys and a local trust setup. The runbooks explain those steps. Never use example IPs as your own settings without checking which machine they identify. Do not send private keys to GitHub. A browser asking for a client certificate needs the operator certificate and matching private key installed in the Mac browser or keychain.

The current recorded VM test used Ubuntu 24.04.5 on kernel 6.8.0-155-generic. Results are specific to that VM and lab build. They do not establish Windows or macOS agent support or production readiness.

## Build locally

Use a regular development account on **Linux amd64**. The recorded build uses Go **1.27.5** and GNU Make. The [module file](go.mod) declares Go 1.25.0 and pins `cilium/ebpf` v0.22.0 and `x/sys` v0.43.0. Generated Linux eBPF objects and Go bindings are checked in.

### First checkout

With access to the private repository and an approved Go module source, run the following commands.

```sh
git clone https://github.com/iamHelios04/watchpost-edr.git
cd watchpost-edr
go version
GOTOOLCHAIN=local go mod download
GOTOOLCHAIN=local go mod verify
make build-lab
```

The build uses one Go build job. It creates three programs under `build/`.

| Program | Purpose |
| --- | --- |
| `helios-agent` | Attach selected Linux sensors, validate events and report health. |
| `helios-labspool` | Inspect and recover protected queues, replay records and perform offline key maintenance. |
| `helios-labrelease` | Verify signed lab releases, supervise the collector and manage durable collection. |

### Explore an event without starting the sensor

From the repository root, use Python 3 to display the full sample from [Reading an event](#reading-an-event).

```sh
python3 -m json.tool schema/events/testdata/compat/additive-exec.ndjson
```

Look for `source`, `process.pid` and `field_status`. This fixture deliberately includes an extra field to exercise compatibility with newer records. The [compatibility tests](schema/events/compat_test.go) show how the reader handles it.

### Development commands

| Command | What it does |
| --- | --- |
| `make build` | Build the foreground agent only. |
| `make verify` | Run Go tests, vet and the agent build with the module proxy disabled. Populate the module cache first. |
| `make generate` | Regenerate the embedded objects and bindings using the pinned `bpf2go` tool, Clang 18, LLVM 18 and libbpf headers. Review changes and digests against the [loader](sensors/linux/loader/run.go). |
| `make stage-lab` | Assemble binaries, service templates, notices and checksums in a new private staging directory. |

### Running a sensor in the lab

Building the binaries requires no live attachment. Native collection requires an authorized Linux lab, compatible kernel type information (BTF), ring-buffer support, the selected hooks and appropriate access. CO-RE lets the loader adapt kernel field offsets to the running kernel's type information. Each profile still needs a compatible hook.

The foreground agent expects an operator-provisioned UUIDv4 through `-endpoint-id` and **two distinct local pipes**. Standard output carries JSON Lines events. Standard error carries health and loss reports. Foreground runs default to 60 seconds and allow up to 120 seconds. The [execution harness](tests/integration/linux_exec.py) manages both streams and checks outcomes and cleanup.

Before a native run, review [host prerequisites](COMPATIBILITY.md), [lab safety rules](SECURITY.md) and the [test plan](TEST_PLAN.md). The [guest procedure](docs/development/linux-virtualbox-acceptance.md) covers isolated service and recovery exercises. Reboot, module lifecycle and sudden power interruption exercises belong in the authorized disposable VM.

## Security and service operation

- **Collection scope.** The default execution profile excludes names, filenames, parent details and credentials. The sensor excludes command-line arguments and environment contents. Treat optional process details and network metadata as private telemetry.
- **Service privileges.** The [durable systemd unit](packaging/lab/helios-durable@.service) runs as `helios-sensor` with a bounded capability set. It requires the collector to drop capabilities after attachment. The standard unit restricts sockets to the local UNIX family. The delivery experiment uses a separately configured lab setup.
- **Local protection.** The spool uses authenticated AES-GCM encryption. The service receives its key through systemd credentials. Recovery requires the corresponding key. Keep keys, raw events and generated lab state outside Git.
- **Trust and releases.** The lab supports signed configuration, signed upgrade and rollback, and mutual TLS for loopback delivery. Local certificate issuance, renewal and revocation exercises use operator-controlled trust. The private LAN profile supports pinned delivery. Automated fleet enrollment remains open.
- **Health.** Check capture, spool pressure and delivery separately. A watchdog restart can restore collection while leaving an earlier interval uncertain. The latest recovery code reports that uncertainty separately from current health.

Review the [threat model](THREAT_MODEL.md), [trust workflow](docs/development/lab-trust.md) and [service controls](docs/adr/0009-linux-service-controls.md) for the assumptions behind these safeguards.

## What has been verified

The **27 December 2026 Linux Layer 1 audit** awarded **14 of 20 weighted points (70%)** against the endpoint requirements. The results below come from specific lab builds. Customer deployment and threat detection accuracy require separate evidence.

| Check | Recorded result |
| --- | --- |
| Execution and privacy controls | On Ubuntu 24.04.5 with kernel `6.8.0-155-generic`, the minimal and detailed profiles each matched 27 controlled successes and 20 negative controls. |
| Deliberate buffer pressure | A small-ring exercise counted 46 hits, 16 submissions and 30 reservation failures. This verifies that the sensor reports loss under pressure. |
| Service and disk recovery | The disposable guest recovered committed records after a process kill and a normal reboot. A separate ext4 image exercised disk exhaustion and recovery. |
| Short outage and retry | The latest short mixed run delivered all 107 queued IDs and the guest receiver stored 194 unique records overall. The receiver recognized a retry after a lost receipt and rejected a conflicting duplicate. |
| Two-hour outage | **Open.** Two runs ended early after guest CPU stalls and watchdog restarts. The second restart found 8,868 queued records. The run ended before replay. The cause of the stalls is unresolved. |
| Controlled restart | The guest preserved 32 encrypted records across interruption and delivered all 52 IDs queued before reconnect. The collector reported an uncertain capture interval. |
| Continuity diagnostic | **Failed.** A 21-second guest CPU soft lockup coincided with a 20.887-second sample gap and a service stop timeout. Host correlation is pending. |

The remaining work includes the 36,000-launch continuity run, sudden power-loss recovery, sustained mixed-workload measurements, broader sensor coverage and further service isolation. Windows and macOS adapters require separate native implementation and testing.

See the [dated VM results](docs/development/linux-acceptance-2026-12-23.md), [full milestone audit](docs/development/linux-layer1-completion-audit.md), [measurements](PERFORMANCE.md) and [known limitations](KNOWN_LIMITATIONS.md). Earlier reports describe their own builds and test conditions.

## Repository guide

| Where to look | What you will find |
| --- | --- |
| [cmd](cmd) | Entry points for the agent, receiver, release tool and spool tool. |
| [sensors/linux/ebpf](sensors/linux/ebpf) and [loader](sensors/linux/loader) | C sensor programs, generated objects, Go attachment and record decoding. |
| [schema/events](schema/events) and [internal/collector](internal/collector) | Versioned event definitions, compatibility fixtures and bounded output queues. |
| [internal/spool](internal/spool), [delivery](internal/delivery) and [transport](internal/transport) | Encrypted storage, replay, receipt checks and peer authentication. |
| [internal/supervisor](internal/supervisor), [labconfig](internal/labconfig) and [labrelease](internal/labrelease) | Collector lifecycle, configuration authority and signed release handling. |
| [packaging/lab](packaging/lab) and [tests/integration](tests/integration) | Service templates and controlled Linux lab exercises. |
| [Requirements](REQUIREMENTS.md), [roadmap](ROADMAP.md) and [progress](PROGRESS.md) | Acceptance criteria, planned work and development history. |
| [Architecture decisions](docs/adr) and [change history](CHANGELOG.md) | Design choices and implementation changes over time. |

This repository is private. Review [third-party notices](THIRD_PARTY_NOTICES.md) and the licensing terms in individual source files before distributing any component.
