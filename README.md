# HELIOS EDR

HELIOS is a private endpoint security project. The initial Layer 1 artifact is a bounded, audit-only Linux amd64 lab sensor for successful process image replacement. The opt-in `-process-lifecycle` profile adds process creation and last-thread termination on the verified kernel. The opt-in `-file-cgroup` lab profile observes regular-file opens in one existing non-root cgroup v2 scope. The opt-in `-network-cgroup` lab profile observes successful IP stream connects in one existing non-root cgroup v2 scope. The opt-in `-credential-cgroup` and `-memory-cgroup` profiles observe selected credential transitions and successful memory protection requests. The optional `-ipc-cgroup` and `-namespace-cgroup` profiles cover UNIX socketpair and UTS creation. Module lifecycle collection has a separate opt-in scope with positive verification pending. An optional standalone [lab spool](docs/development/offline-spool.md) accepts validated event lines and an inherited key. See [signed startup and loopback delivery](docs/development/lab-trust.md) and [private staging and read-only diagnostics](docs/development/lab-staging.md). See [progress](PROGRESS.md), [verification](TEST_PLAN.md) and [scope](ARCHITECTURE.md).

## Build as the development user

Use the verified Go 1.27.5 toolchain and the pinned [Go modules](go.mod). Clang 18, llvm-strip 18 and the Ubuntu libbpf development headers are needed when regenerating the embedded BPF object.

```sh
PATH=/home/helios/.local/helios-toolchain/go1.27.5/bin:$PATH make verify
```

`make verify` uses the local module cache. Use `make generate` to regenerate the object and compare its digest with the reviewed digest in [run.go](sensors/linux/loader/run.go). Host prerequisites and privilege observations are recorded in [compatibility](COMPATIBILITY.md).

The foreground agent requires an operator-provisioned UUIDv4 via `-endpoint-id` and distinct dedicated local pipes for standard output and error. Standard output emits JSON Lines events. Standard error emits session state and loss summaries. `-duration` bounds lab sessions to at most 120 seconds. `-process-details` enables host-wide filename, comm, parent, real credentials and process correlation and is for the isolated, authorized lab. The default collection profile excludes those details.

On this development host the Go toolchain lives under the regular user's home. An equivalent verified toolchain on PATH also works.

The [native harness](tests/integration/linux_exec.py) supervises both pipes, verifies outcomes and cleanup, and emits sanitized test summaries. It has an optional three-pair `--benchmark` mode. Follow the [lab rules](SECURITY.md) and [measurement plan](PERFORMANCE.md).
