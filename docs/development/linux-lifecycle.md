# Linux lifecycle laboratory evidence • 2026-12-15

The [process lifecycle increment](../architecture/linux-lifecycle.md) passed native verification on Ubuntu 24.04.5 amd64, kernel 6.8.0-151-generic. The agent used the same restricted loader capabilities as [M1](linux-exec-m1.md). Both candidate hooks first passed a no-op load, attach and detach check. Native profile validation ran with verified private artifact copies and no retained raw telemetry.

Binary SHA-256 `3d74afc01e88e65bb94f796104ee2c1b04d6a978db1c7b062ff412a805e016ee`. Embedded exec object `9b59b9bf4d24da4d83d278fe0f75e736881f3e1c6812171a1bdf7b13e9c74728`. Lifecycle object `64c6daa2ceee24e11f0321790d5d142495252175e82113d32f9fb51c79c237db`. The original M1 benchmark remains evidence for the artifact specified in that record.

| Check | Result |
| --- | --- |
| Independent process controls | Five child processes, 13 matching events, no duplicate or missing matches. Tested a fork-only child, missing-path attempt, successful image replacement with application exit 1, regular threaded exit and leader-first exit |
| Thread and identity semantics | Two worker TIDs independently witnessed and excluded from process events. Create, exec and exit shared the same boot-scoped process key. Parent PID matched the launcher. Event IDs and source semantics were checked |
| Shared ring saturation | 34 hits, 17 reservation failures, 17 submissions and writes, zero native discards. Drained and verified a fresh creation and termination after recovery. Degraded shutdown took 0.259s |
| Normal lifecycle cleanup | All owned kernel BPF object IDs were gone after finish. Controlled shutdown 0.073s and zero reservation failures |
| Exec regressions | Minimal and detailed profiles each passed 27 execs and 20 negative controls. Prior saturation, blocked output and four injected failure cases remained verified |
| Short resource sample | One 15-second off/on pair with one controlled process per second. 45 events in active session with zero recorded loss. Peak RSS 39,067,648 bytes. See the [performance record](../../PERFORMANCE.md) |

The exit source is an internal kernel function. The current loader fails closed if the expected BTF signature is unavailable. Native compatibility for other kernels, busy workload characterization, full ancestry and process history across gaps remain pending. No install or kernel upgrade was required.
