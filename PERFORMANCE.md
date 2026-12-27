# Measurement protocol

## 2026-12-27 • Short guest delivery sample

On Ubuntu 24.04.5 in VirtualBox, the mixed loopback test accumulated 107 offline records (458,752 allocated bytes) in 6.39 s. Across 199 persisted samples, capture to disk sync had a median histogram upper bound of 33.555 ms, p95 upper bound of 134.218 ms and measured maximum of 185.521 ms. Append to sync peaked at 119.922 ms. Capture to reader peaked at 7.659 ms. Both clock error counters were zero. Independent guest sampling intervals peaked at 475 ms during mixed delivery and 449 ms during restart replay. A separate failed diagnostic had a 20.887 s scheduling gap. These short samples cannot establish sustained latency, explain the earlier outlier or size fleet storage. See the [audit](docs/development/linux-layer1-completion-audit.md).

**Synthetic benchmark results appear below.** [Host capacity](docs/development/environment.md) records only a read-only inspection. The two 1.10 GHz cores share the workload with the collector and measurement tools.

## M1 measurement procedure

1. Record host, kernel, CPU frequency conditions, available memory, swap, free disk, revision or source digest, build options, record size, ring bytes, counters, worker count and sink. Agree a duration, temperature stop condition and output budget before any run. Use one build job. Check thermal data if available. Stop on memory pressure, overheating or host disruption.
2. On an authorized quiet lab host, compare sensor off and on with the same bounded harness and output sink. Alternate order across three pairs. Per trial measure 30 seconds idle and 60 seconds at one direct /usr/bin/true launch per second. Warm up separately. Expect 60 independently observed successes per sensor-on workload arm and no unexplained miss, duplicate or drop. Confirm no attachment in the baseline arm. A missed harness launch invalidates the trial. This is a synthetic reference workload only.
3. Sample /proc/stat and collector CPU time, RSS, peak RSS, memory availability and disk usage at start, intervals and end. Use the same sampler in both arms. Avoid spawning per-sample utilities that add execs. Define host busy percent as 100 × (total tick delta less idle and iowait deltas) / total tick delta across CPUs, excluding guest columns already included in user and nice. Report tick anomalies and [iowait limitations](https://docs.kernel.org/filesystems/proc.html) separately. See [guest accounting](https://github.com/torvalds/linux/blob/v6.8/kernel/sched/cputime.c#L132-L147). Compute the mean of paired on-minus-off percentage-point differences separately for idle and workload. Report collector CPU seconds divided by elapsed seconds as percent of one core. Include workload wall-time changes. Process CPU alone omits kernel work.
4. Report ring capacity and actual map allocations where observable, per-CPU counter storage, program and queue costs, JSON bytes, writes, retries, drops and unknowns. Separate mapped memory from private allocations to avoid double counting. Never treat ring data capacity as total kernel cost.
5. Measure capture-to-reader latency using matching CLOCK_MONOTONIC samples after validating [time namespace](https://man7.org/linux/man-pages/man7/time_namespaces.7.html) and boot scope. Measure reader-to-write duration separately. Report sample count, median, p95 and max, trial range, unmatched launches, duplicates, invalid events and loss counters. Document clock uncertainty. Test deliberate saturation separately from ordinary trials.
6. Keep sanitized summaries only. Bound captured output and stop if the budget is exhausted. No long or high-rate workload without prior notice.

Provisional objectives are under 2 percentage points added mean host CPU and peak collector RSS under 100 MB (100,000,000 bytes) during a defined representative workload. For M1 compare the synthetic workload mean CPU delta and the maximum observed collector peak across active trials against these goals. Keep idle results separate. Report all three pairs. Missing measurements or invalid controls leave T9 open. A measured budget miss requires review before expansion. Revisit the workload and budgets after M1. Report noisy or negative deltas honestly. No fleet or customer claims from the lab.


## Measured M1 trials · 2026-12-15

Ubuntu 24.04.5, kernel 6.8.0-151-generic, two cores. The measured binary and harness are recorded in [native evidence](docs/development/linux-exec-m1.md). The benchmark used the default minimized profile, 256 KiB ring, 248-byte payload, separate local pipes, one reader and GOMAXPROCS=1. Each arm used 30 seconds idle then 60 sequential launches at one launch per second. Native smoke trials ran before the timed pairs. The supervisor checked memory and temperature every second without starting a sampler process. It used 85 °C and 256 MiB available memory as stop thresholds.

| Pair | Run order | Idle CPU off/on | Workload CPU off/on | Idle delta, pp | Workload delta, pp | Peak agent RSS, bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Off then on | 9.933% / 9.682% | 10.040% / 12.130% | -0.251 | 2.090 | 27,058,176 |
| 2 | On then off | 10.364% / 9.330% | 10.205% / 10.811% | -1.034 | 0.606 | 26,206,208 |
| 3 | Off then on | 10.323% / 10.984% | 12.327% / 10.280% | 0.661 | -2.047 | 26,259,456 |

Mean host CPU difference was -0.208 percentage points idle and 0.216 points under the reference workload. Peak agent RSS was 27,058,176 bytes. Both provisional budgets passed for this synthetic workload. Host noise includes paired deltas of either sign. All 180 controlled active-arm launches matched exactly, with zero observed reservation failures, invalid records and write failures. Ambient process events are retained in full-session accounting.

| Pair | Session events | Collector CPU idle/workload, one core | Mean launch off/on, ms | Event / health bytes | Capture-to-reader upper median / upper p95 / max, ms | Reader-to-write upper median / upper p95 / max, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 60 | 0.100% / 0.167% | 7.223 / 7.201 | 51114 / 603 | 0.262 / 1.672 / 1.672 | 0.262 / 1.049 / 1.265 |
| 2 | 62 | 0.133% / 0.167% | 7.371 / 7.336 | 52814 / 601 | 0.262 / 1.049 / 1.566 | 0.262 / 0.962 / 0.962 |
| 3 | 60 | 0.167% / 0.150% | 7.441 / 7.360 | 51113 / 601 | 0.262 / 1.801 / 1.801 | 0.262 / 0.733 / 0.733 |

Latency used the native CLOCK_MONOTONIC capture and receipt clock. Quantiles are upper bounds of fixed histogram buckets, capped at the measured maximum. Reader-to-write timing covers receipt, normalization and complete acceptance by the local pipe. All latency samples were valid. Peak observed temperature was 52 °C. Minimum available memory across all arms was 6,786,428 KiB. On/off launch times are synthetic. No fleet inference follows from these trials.

A separate inspection of the same default configuration reported 275,864 bytes of memlock accounting for the ring map, 440 bytes for the per-CPU counter map and 4,096 bytes for the tracepoint program. bpftool reported 584 translated and 376 JIT-compiled program bytes. The embedded object and its runtime relocation dependencies also contribute to process memory. These kernel accounting values and user RSS should not be added as if they were independent physical allocations.


## Final revised build trials · 2026-12-15

Ubuntu 24.04.5, kernel 6.8.0-151-generic, two cores. The final revised binary and harness are recorded in [native evidence](docs/development/linux-exec-m1.md). The benchmark used the default minimized profile, 256 KiB ring, 248-byte payload, separate local pipes, one reader and GOMAXPROCS=1. Each arm used 30 seconds idle then 60 sequential launches at one launch per second. Native smoke and fault trials ran before the timed pairs. The supervisor checked memory and temperature every second without starting a sampler process. It used 85 °C and 256 MiB available memory as stop thresholds.

| Pair | Run order | Idle CPU off/on | Workload CPU off/on | Idle delta, pp | Workload delta, pp | Peak agent RSS, bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Off then on | 10.254% / 10.637% | 10.046% / 9.683% | 0.383 | -0.363 | 26,808,320 |
| 2 | On then off | 9.842% / 12.405% | 9.466% / 10.447% | 2.563 | 0.981 | 27,160,576 |
| 3 | Off then on | 9.719% / 9.701% | 9.939% / 9.669% | -0.018 | -0.270 | 27,013,120 |

Mean host CPU difference was 0.976 percentage points idle and 0.116 points under the reference workload. Peak agent RSS was 27,160,576 bytes. Both provisional budgets passed for this synthetic workload. Host noise includes paired deltas of either sign. All 180 controlled active-arm launches matched exactly, with zero observed reservation failures, invalid records and write failures. Ambient process events are retained in full-session accounting.

| Pair | Session events | Collector CPU idle/workload, one core | Mean launch off/on, ms | Event / health bytes | Capture-to-reader upper median / upper p95 / max, ms | Reader-to-write upper median / upper p95 / max, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 60 | 0.133% / 0.167% | 7.177 / 7.500 | 51112 / 601 | 0.262 / 2.097 / 2.120 | 0.262 / 0.666 / 0.666 |
| 2 | 60 | 0.100% / 0.167% | 7.412 / 7.431 | 51115 / 603 | 0.262 / 2.097 / 2.230 | 0.262 / 1.026 / 1.026 |
| 3 | 60 | 0.100% / 0.167% | 7.497 / 7.461 | 51117 / 603 | 0.262 / 1.393 / 1.393 | 0.262 / 1.049 / 1.193 |

Latency used the native CLOCK_MONOTONIC capture and receipt clock. Quantiles are upper bounds of fixed histogram buckets, capped at the measured maximum. Reader-to-write timing covers receipt, normalization and complete acceptance by the local pipe. All latency samples were valid. Peak observed temperature was 56 °C. Minimum available memory across all arms was 6,756,596 KiB. On/off launch times are synthetic. No fleet inference follows from these trials.

## Lifecycle smoke cost

One illustrative off/on pair used 15 sequential true launches per arm, with detailed exec and process lifecycle enabled in the active arm. Host CPU was 11.624% off and 11.594% on. Collector CPU was 0.200% of one core and peak collector RSS was 39,067,648 bytes. The agent wrote 45 controlled events with zero recorded loss. Output used 40,179 event bytes and 615 health bytes. The capture-to-reader p95 upper bound was 1.049 ms and the reader-to-write p95 upper bound was 0.524 ms. This shorter trial provides smoke evidence only. See [the lifecycle results](docs/development/linux-lifecycle.md).

The later ancestry build repeated the 15-launch off/on pair. Host CPU was 11.579% off and 12.256% on. Peak collector RSS was 40,210,432 bytes and collector CPU was 0.333% of one core. It emitted 45 controlled events without recorded loss. The 256-byte native record and stable parent key produced 42,758 event bytes. Capture-to-reader p95 upper bound was 0.524 ms and reader-to-write p95 upper bound was 1.049 ms. This is a separate short trial for the new artifact.

## Scoped IPC and namespace smoke measurement

The four-event run peaked at 38,113,280 bytes RSS, with zero recorded loss. [Native evidence](docs/development/linux-ipc-namespace.md)

## Scoped memory smoke measurement

The two-event test peaked at 37,736,448 bytes RSS. No throughput estimate is available. [Native evidence](docs/development/linux-memory.md)

## Scoped credential smoke measurement

The verified credential session peaked at 39,600,128 bytes RSS with two matched records and no observed loss. [Native evidence](docs/development/linux-credentials.md)

## Scoped file and network smoke measurements

The isolated file and network integration sessions reached peak collector RSS of 40,210,432 bytes and 39,907,328 bytes respectively. These are short functional test samples on different reviewed builds. File native output reconciled three file events and one exec event. Network reconciled two connect events. Neither smoke test establishes file or network throughput or a paired CPU overhead estimate. See the [file](docs/development/linux-files.md) and [network](docs/development/linux-network.md) evidence.

## Current artifact short audit · 2026-12-15

One Go build job, Ubuntu 24.04.5 amd64, Linux 6.8.0-151-generic, default minimized exec profile, 256 KiB ring and local pipe. The audit harness used alternating three pairs with 10 seconds idle and 20 controlled launches at one per second per arm. The tested agent SHA-256 was `d0e8b24c597a32be3844d744ab01d2ce2dd6c699ce9c41f1c1f8212c44cf8b2d`.

| Pair | Order | Idle CPU off / on | Workload CPU off / on | Workload delta, pp | Active peak RSS, bytes | Session writes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Off then on | 14.293% / 8.186% | 8.856% / 9.518% | +0.662 | 26,566,656 | 26 |
| 2 | On then off | 9.697% / 8.220% | 9.465% / 9.197% | -0.268 | 27,009,024 | 20 |
| 3 | Off then on | 7.897% / 8.148% | 9.355% / 14.361% | +5.006 | 26,423,296 | 61 |

The mean workload delta was +1.800 percentage points. Collector CPU was 0.2% of one core in each workload arm. All 60 witnessed launches matched and all 107 submitted records were written, with no observed ring, decoding or output loss. Worst capture-to-reader latency was 2.160 ms and worst reader-to-write duration was 1.390 ms. Maximum observed temperature was 48 °C. Minimum available memory was 6,850,584 KiB. The third active arm had 41 ambient events and a CPU difference above the provisional mean budget. Idle deltas were noisy. The short result leaves current full-duration verification, mixed profiles, transport, offline spool and sustained workloads open. The prior M1 trials remain the evidence for the original M1 budget. [Completion audit](docs/development/linux-layer1-completion-audit.md)

## Exec and lifecycle paired run · 2026-12-16

One synthetic baseline and one active arm ran for 90 seconds each at one successful exec per second on the existing Ubuntu amd64 host. Active collection included exec details, create and exit, a 256 KiB ring, an eight-line delivery queue and one-second health sampling. SHA-256 `64737917c2d4ace2dd87a3a7922c744f99f407bd46a925114b2ad02d38c5e760`. All 90 independent launches matched all three expected records. The agent accounted for 364 records including ambient activity, with no observed reservation, decode or output loss.

| Host CPU baseline | Host CPU active | Delta | Collector CPU, one core | Collector peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 16.339% | 17.690% | +1.351 pp | 0.367% | 40,624,128 bytes |

Active peak temperature was 48 °C. The active minimum available memory was 6,871,008 KiB. Capture-to-reader p95 upper bound was 2.097 ms and the maximum was 148.217 ms. Reader-to-write maximum was 41.244 ms with batching enabled. Shutdown took 0.186 seconds. This single pair covers the stated synthetic workload. Repeated mixed-file, network, spool and representative-load trials remain open.

## Mixed Linux profiles on the NUC

Two paired 60-second arms at one process per second alternated the baseline and collection order. Each controlled process produced nine independently checked events across process lifecycle, regular-file operations, IPv4 loopback, socketpair and anonymous pipe creation. The workload used a temporary cgroup and private loopback namespace. Both active arms used the standard ring, queue depth eight and one-second heartbeats. The first sustained attempt hit the harness pipe byte limit. The successful run used a fixed 4 MiB observation limit without changing the collector or the loss requirements.

| Pair | Host CPU baseline | Host CPU active | Delta | Collector CPU, one core | Active records | Active RSS peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 11.756% | 12.528% | +0.772 pp | 0.617% | 1,067 | 54,276,096 bytes |
| 2 | 11.401% | 11.802% | +0.401 pp | 0.617% | 1,033 | 54,599,680 bytes |

The mean paired difference was +0.587 percentage points. Both active arms reconciled all 2,100 written records with zero observed loss, including 1,080 independently matched workload records. Maximum reported temperature was 49 °C. Capture-to-reader p95 upper bounds were 2.097 ms and 1.049 ms. The first active arm had an outlier of 1.023 seconds. The second maximum was 2.955 ms. Reader-to-write maxima were 41.668 ms and 40.353 ms. These measurements cover the NUC and this synthetic workload. Production workload, durable spool throughput and repeatable tail-latency acceptance remain open. [Benchmark fixture](tests/integration/linux_mixed.py)

## Startup ordering retest

The collector previously attached the host-wide exec hook before the optional profiles had finished initializing in the mixed workload. Event capture could begin while the ring was still unread. The retest attaches exec after optional hooks and reports startup and running latency alongside the unchanged all-event distribution. The historical 1.023-second record had no phase marker, so its cause cannot be proven retrospectively.

Two 60-second mixed-profile pairs covered 120 controlled processes and reconciled all 2,172 submitted records with zero observed loss. The final active artifact was 745acd246d62570df86df4a06b3361ed01ace1e408a1c1049b6dc7e407064107.

| Pair | Baseline CPU | Active CPU | Difference | RSS peak | Capture-to-reader p95 bound | Capture-to-reader maximum |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 9.987% | 11.388% | +1.401 pp | 53,977,088 bytes | 2.097 ms | 138.363 ms |
| 2 | 9.323% | 10.223% | +0.900 pp | 50,229,248 bytes | 1.049 ms | 128.410 ms |

The average paired CPU difference was +1.151 percentage points. All measured events fell in the running phase. The retest did not reproduce a one-second latency. It still observed roughly 130 ms running outliers. Tail-latency closure requires a declared target, longer workload distributions and attribution of those remaining stalls.

## Disposable VirtualBox guest retest

Ubuntu 24.04.5 amd64, kernel 6.8.0-151-generic, four vCPUs and roughly 5.7 GiB RAM. The first one-second-slot baseline exceeded its deadline and was discarded. The published run uses two paired 90-second trials at one controlled process per two seconds, with the starting arm reversed for pair two. The agent digest was 745acd246d62570df86df4a06b3361ed01ace1e408a1c1049b6dc7e407064107. A private cgroup and loopback namespace exercised nine checked events per process. The lab service fixture had already been removed. No usable thermal reading was exposed by the guest.

| Pair | Guest CPU baseline | Guest CPU active | Difference | Collector CPU, one vCPU | Records written | Peak RSS | Capture-to-reader p95 bound | Capture-to-reader max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0.322% | 0.466% | +0.144 pp | 0.411% | 772 | 53,174,272 bytes | 1.049 ms | 1.468 ms |
| 2 | 0.366% | 0.527% | +0.161 pp | 0.444% | 780 | 51,970,048 bytes | 1.049 ms | 1.895 ms |

The paired mean was +0.153 percentage points of guest CPU. Both active arms reconciled all 1,552 records, including 810 independently matched records from 90 controlled processes, with zero observed reserve failures, discards or clock errors. All measured events fell in the running phase. Reader-to-write maxima were 47.051 ms and 47.681 ms. This evidence applies to the stated synthetic rate and guest. Representative deployment load and a declared production tail-latency target remain open.

## Durable exec service on VirtualBox · 2026-12-16

On the Ubuntu 24.04.5 guest running Linux 6.8.0-151-generic, the fixture issued a paced loop of temporary-file operations, localhost connections, UNIX socketpairs and direct execs during a baseline and an active arm. The signed service collected only exec events and synced each encrypted record on ext4. The active arm ran for 90.32 seconds. It independently matched all 278 controlled execs and reconciled 343 kernel submissions, collector writes and durable records with zero observed loss. All four observed service BPF objects were released at stop.

| Measure | Result |
| --- | ---: |
| Baseline / active controlled launches | 193 / 278 |
| Baseline / active guest CPU | 0.696% / 2.085% |
| Raw guest CPU difference | +1.389 percentage points |
| Service cgroup CPU, one vCPU equivalent | 2.752% |
| Service cgroup peak memory, bytes | 54,550,528 |

Two earlier fixed-rate attempts exceeded the pacing bounds. The measured pair used fixed wall time and still completed unequal workloads. The raw guest CPU difference includes that workload difference and guest scheduling effects. This single pair confirms continuous durable operation and gives a resource observation. Representative mixed-sensor throughput, matched-pair CPU overhead and capture-to-fsync latency remain open. [Native fixture](tests/integration/linux_guest_service.py)

The December 17 one-hour guest diagnostic completed the 18,000 offline stimuli. The fixture itself consumed 337.016 CPU seconds and peaked at 121.9 MiB across the run including replay. This includes repeated directory scans and the receiver. Guest stalls and restarts invalidate uninterrupted throughput claims. The next comparison limits service CPU placement and reduces repeated directory scanning. Multiple changed variables preclude single-cause attribution.

## Local synthetic durable handoff

On the development NUC, HELIOS_LOCAL_MIXED=1 TestMixedDurability supplied a 1,500-record stream with equal counts of exec, anonymous pipe and stream connection events. The supervised parser and encrypted spool persisted 1,230,000 ciphertext bytes in 4.2174 s, then reopened the spool and matched every record by UUID and bytes. Test binary elapsed time was 5.3398 s, user CPU 1.7867 s, system CPU 1.0204 s and peak RSS 14,720 KiB including the expected fixtures. One Go execution slot. This measures a short synthetic local write and readback path. Native hooks, durable network receipt, sustained overhead, loss under overload and outage recovery require separate measurement.

### Durable latency instrumentation

The opt-in -durable-latency switch adds fixed-size histograms for append-to-sync and capture-to-sync, plus the sensor's existing capture-to-reader and reader-to-write summary. Only successful appends contribute latency samples. Failed clock reads and future monotonic timestamps count separately. These summaries do not include receiver acknowledgment time.

A repeat of the 1,500-record local test with timing enabled took 4.5625 s for the write path and 5.67 s through replay. The 1,500 successful append-to-sync samples had a median upper bound of 4.194303 ms, p95 upper bound of 8.388607 ms and measured maximum of 20.910371 ms. Synthetic capture timestamps are placeholders, so capture-to-sync values from this run are unusable for native latency claims. The VM mixed fixture requires complete sample counts and zero clock errors.

### 2026-12-17 · one-minute mixed TLS replay on the NUC

A single unprivileged Go test process ran the encrypted spool, drain worker, TLS 1.3 client and mutually authenticated loopback receiver with GOMAXPROCS=1. Generated 600 synthetic records at 100 ms spacing after each append, equally divided between ancestry exec, failed unlink, pipe and network connect. HTTP 503 persisted for the first 200 appends. After recovery the receiver synchronized each unique line before responding, omitted one valid receipt and returned one wrong digest. All 600 unique lines (499,350 bytes) matched exactly on disk. There were 10 unconfirmed attempts including two records committed before a retry. Both retries were deduplicated. All 600 were retired with zero pending. Maximum sampled queue after append was 268 records.

GNU time measured 63.22 seconds elapsed, 6.22 user seconds, 1.46 system seconds, 12% CPU and 17,280 KiB peak RSS for the combined fixture. This is a local delivery regression at a paced rate. It excludes live capture, service overhead, external network conditions and receiver restart. The two-hour native continuity gate remains open.

## 2026-12-22 • Linux development build

No new samples. The earlier 600-event loopback run predates object hooks, optional scheduling, retained ancestry and per-attempt trust refresh. Measure capture, persistence and delivery latency separately with retry counts, disk reserve, CPU, peak RSS and guest scheduling gaps. The historical 1.023-second observation remains unexplained.

### 2026-12-22 • Service follow-up

The sender shares the validated head decode. Retirement still authenticates the file and compares the exact accepted bytes. Short capacity retries add up to 775 ms of programmed wait before failure, excluding scheduler and I/O time. They postdate the historical outlier. No new measurements or throughput claims.

## 2026-12-23 • Native validation

A 90.18-second active durable arm matched 261 controlled execs. Peak cgroup memory was 54,554,624 bytes and service CPU was 4.65% of one core. The baseline matched 198 controlled execs. These unequal loads leave comparative overhead acceptance open. The mixed loopback run had a 2.360 ms maximum capture-to-reader delay and a 57.023 ms maximum capture-to-sync delay. The historical 1.023-second outlier has no proven cause. See [the run record](docs/development/linux-acceptance-2026-12-23.md).

### 2026-12-24 • One-minute mixed loopback regression

The local bounded synthetic run retired 600 unique events through the temporary TLS receiver in 63.41 seconds. It exercised 11 retries and two duplicate retries, peaked at 256 sampled queued records, and committed 499,350 bytes at the receiver. The combined test fixture used 5.99 user CPU seconds and 1.39 system CPU seconds, or 11% of one CPU by GNU time, with 15,744 KiB maximum RSS. All 600 were retired. The representative native mixed workload and the two-hour outage remain separate gates.

## 2026-12-26 • Layer 4 offline comparison

On the two-core Intel Celeron 847 development host with GOMAXPROCS=1, Go benchmarks used 48 historical events and 256 benign holdout execs. Five timed iterations measured 31.22 ms and 1,818,547 allocated bytes per combined behavioral and rule comparison including JSON encoding. Rules alone on the same holdout took 28.58 ms and 1,744,228 allocated bytes per iteration. These are cumulative allocations, not peak RSS. Inputs were in memory. The comparison excludes initial snapshot I/O and dataset parsing. Reproduce with `go test -p=1 ./internal/behavior -run '^$' -bench . -benchmem -benchtime=5x`.

One complete CLI run against the encrypted synthetic reference (48 records) and cumulative current snapshot (58 records) took 70 ms wall time, including authenticated reads, model fitting, rule evaluation and report output. This single-host lab measurement does not establish sustained throughput, customer latency or fleet memory requirements. [Dataset, model and accuracy evidence](docs/development/layer4-behavior.md)

**2026-12-27 Layer 7 local journal.** The one-minute synthetic run targeted 50 records/s and verified 3,000 records after reopening. Elapsed 59.985 s, Python CPU 6.662 s, peak RSS 20,352 KiB, SQLite database 1,384,448 bytes. Append latency p50 4.708 ms, p99 8.909 ms, maximum 14.673 ms. This measures metadata append on the lab host. End-to-end sensor, network delivery and fleet overhead require separate trials.

## Layer 8 console recovery

On 2026-12-27 the unprivileged loopback fixture `tests/integration/layer8_recovery.py` seeded 512 inventory rows and 19,872 synthetic metadata records in disposable storage. Four mutual TLS clients each submitted 32 unique governance signals. Times cover request through receipt, including TLS and database commits. After the writes the fixture checked the 20,000-row ceiling, refused one extra record, killed the disposable active process and probed the local standby with a new TLS connection. Takeover starts after confirmed process exit. Child peak RSS is the largest terminated child reported by `RUSAGE_CHILDREN`.

| Run | Write phase, s | Median, ms | p99, ms | Max, ms | Takeover, ms | Child peak, KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial | 2.379 | 36.67 | 566.86 | 968.98 | — | — |
| Revised 1 | 1.525 | 45.55 | 67.40 | 81.02 | 38.7 | 58,328 |
| Revised 2 | 1.862 | 49.37 | 147.87 | 168.29 | 34.0 | 58,420 |
| Revised 3 | 1.552 | 45.53 | 99.50 | 127.51 | 36.0 | 58,072 |
| Final regression | 1.534 | 46.45 | 72.64 | 73.02 | 34.6 | 58,312 |

The revised path maintains counts in the same transaction as the records and serializes local relay writes before SQLite contention. The trials show higher median latency and lower tail latency. The final run checked all 128 priority records by count after recovery, sampled the last payload of each writer, retried a prior receipt, denied the old session and passed the database integrity check. This short fixture neither simulates 512 concurrent machines nor measures a host outage, in-flight power loss or sustained throughput.

## Layer 8 two-tenant exercise

On 2026-12-27 `python3 -B tests/integration/layer8_load.py --seconds 120` ran both relay workloads and authenticated dashboard reads against one loopback service. A separate admission probe held four accepted requests from one tenant, verified that tenant's fifth request received HTTP 429 and confirmed the other tenant could still access its assigned endpoints and dashboard.

| Workload target | Unique receipts | Exact retries | Heartbeats | Median, ms | p99, ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10 per second | 1,194 | 120 | 120 | 22.80 | 37.24 |
| 2 per second | 240 | 24 | 24 | 23.66 | 37.68 |

The fixture verified database integrity, tenant counts and inventory scope after 438 dashboard reads. All 1,434 unique records were present once by count. Times include TLS for each unique delivery. The 120.15-second workload consumed 43.60 process CPU seconds, about 36% of one core for the combined Python server and clients. The process peak including fixture setup was 62,996 KiB. The database occupied 2,162,688 bytes. Other local activity was not isolated. This bounded run measures one synthetic mixture. It does not measure agent overhead, prove storage fairness or set an enterprise service objective.
