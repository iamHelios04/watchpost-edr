# Native sensor contract • proposal v0

This is a behavioural interface for Go implementation review. The core owns configuration, cancellation, output, identity and schema. The adapter owns native resources and decoding. A session is one run. Keep context cancellation distinct from the finite cleanup budget. The core owns output totals and the adapter owns native and decoder counts. Merge them by session without double counting. No raw kernel pointer or borrowed ring memory crosses the boundary.

| Operation | Inputs and outputs | Guarantees |
| --- | --- | --- |
| Probe | Context → capability report and errors | Non-mutating baseline. Name sensor, version, event types, optional fields, required permissions and constraints. States include available, unsupported, denied and unknown. Enforcement list empty. Flag checks requiring separate authorization |
| Open | Context and validated immutable configuration → session or error | Validate schema and ABI versions, capacity bounds, privacy settings and audit mode before allocation. After authorization prepare objects, counters and reader. Unwind partial failure in reverse order |
| Run | Context and synchronous bounded sink accepting a typed observation → terminal error or orderly stop | One call per session. Attach after reader setup. Signal ready through Health only after attachment and running reader. Report stage-specific errors. Never retry permanent failures in a loop |
| Health | Concurrent snapshot → state, capabilities, last error, counters, start and last observation times | Distinguish starting, running, degraded, failed, stopping and stopped. An idle host alone proves neither failure nor health. Unknown counter reads carry errors |
| Close | Bounded shutdown → cleanup error if any | Idempotent, safe during Run and after cancellation. Coordinate one cleanup owner. Detach, drain within budget, interrupt remaining reads, snapshot counters, close native resources and join workers. Preserve terminal errors |

## Data flow and backpressure

- Require a single reader and bounded record sizes. Validate before copying into owned typed fields. Sink results distinguish accepted, dropped with reason and fatal error. No per-event goroutines. No unbounded user queue. M1 proposes one in-progress observation with no additional queue and [bounded dedicated output pipes](linux-exec.md). A future callback adapter may need a finite handoff. Declare its ordering, capacity and overflow behavior separately. Set and test finite write and shutdown deadlines, including blocked pipes. On persistent output failure stop visibly.
- Report cumulative per-session count of hook hits, failed reservations, submitted records, native discards, records read, invalid records, processing failures, sink drops, write failures and successful writes. Track optional field read failures separately. Aggregate all possible CPU slots outside the hook. See [terminal accounting](../../TEST_PLAN.md). Attribute native, decoder, processing and output failures to distinct stages. Keep metrics available even when the ring is full. Rate-limit diagnostics.
- Cancellation detaches first, then drains within budget while the reader and maps still exist. Interrupt a blocked reader at the deadline. Report in-flight or unexplained differences as unresolved. Release reader, maps and programs even on errors. Essential failures return nonzero. Do not pin objects in M1.
- Logs include stage and error class without raw payloads. A verifier failure, access denial, incompatible layout, output error and normal cancellation must be distinguishable. A sensor that cannot attach never transitions to running. Defer dynamic configuration and policy methods until needed.

## Implemented portable boundary

The CLI uses internal/collector Sensor, Output and Reporter interfaces. Linux keeps native resources private. The output boundary transfers owned encoded, schema-validated event lines. Readiness reports active source profiles. This reports attachment and configured coverage. It does not replace native event verification. The full probe and lifecycle proposal above remains a design target.
