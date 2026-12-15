# Bounded delivery and runtime health

The Linux CLI uses the portable collector contract. Output is synchronous by default. The opt-in queue holds up to 64 validated lines of at most 4096 bytes each. It flushes in FIFO order when full, at a 40 ms collection threshold, or during the bounded shutdown drain. Output writes still share the existing deadlines. Pending records abandoned after a fatal error are counted separately from failed writes and kernel drops.

The optional health interval emits a live snapshot while polling. Readiness names the attached profiles. A live snapshot can observe in-flight differences and does not declare reconciliation. An unavailable kernel snapshot carries an explicit error. Only the terminal accounting state can declare reconciliation.

Build, vet and FIFO capacity and abandonment unit tests passed. The native delivery harness exercised four execs with queue depth 8, observed the periodic snapshot and verified terminal reconciliation with zero loss. Shutdown took 0.225 seconds. IPC, UTS, default exec and detailed exec, ring saturation and broken-output regressions passed on the same boot. Tested agent SHA-256 `d77a604a383d64f9efb8825b4e38db5f52ea99c85ad7ae0f13d86d863c1b7f1a`. The run does not establish production throughput or unattended health coverage.
