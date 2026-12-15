# Common event contract • draft 0.1

One UTF-8 JSON object per LF-terminated line. A shared envelope carries identity, receipt, host and provenance. Each profile defines payload, time domain, optional fields and meaning. M1 covers a successful Linux image replacement. Process creation, inventory snapshots, findings and authorization decisions require separate profiles. No published schema or compatibility claim exists.

## Required in M1

Dots denote nested objects except for literal paths inside field_status. M1 operates without enrollment or a host fingerprint.

| Field | Representation and rule |
| --- | --- |
| schema_version | String "0.1". Compare numeric major and minor components independently of native ABI, sensor version and transport |
| event_id, session_id | Canonical lowercase [UUIDv4](https://www.rfc-editor.org/rfc/rfc9562.html#section-5.4) strings using OS randomness. One event ID per accepted observation, one session ID per collector start. Fail visibly on generation failure. Preserve both on replay |
| category, type, action, outcome | Closed values process, process.exec, exec, success. Outcome covers image replacement only |
| source, sensor_version | linux.sched.sched_process_exec and actual immutable build identifier. A version does not authenticate the source |
| observed_at | UTC RFC 3339 receipt time ending in Z with up to 9 fractional digits. Sample at read time. Clock jumps can reorder these values |
| time.monotonic_ns | Unsigned decimal string in uint64 range without signs, whitespace or leading zeros except "0". Preserve precision across clients |
| time.clock, time.quality | CLOCK_MONOTONIC and monotonic_only. Compare within a known session and verified clock domain only |
| host.os, host.arch | linux and amd64 using Go platform names |
| process.pid | JSON integer, Linux host TGID in 1 through 2147483647. Never a stable process identity |
| extensions.linux.version, extensions.linux.pid_scope | String "1" and initial_pid_namespace after confirming scope. No free-form payloads |
| field_status | Object mapping paths to reasons. For the minimal object process.ppid is unsupported. process.name, process.exec_filename, user.uid and user.gid are redacted by policy before collection |

## Presence and future fields

Within the profile each applicable optional leaf has either one validated value or one reason. The four reason strings are `unsupported`, `unavailable`, `unknown` and `redacted`. Omit unused parent groups. Unsupported means no capability, unavailable means a supported read failed, unknown means inconclusive evidence, and redacted means deliberately withheld. No empty strings, nulls or fabricated zeros. Reject contradictory statuses. Exclude arguments, environment, file contents and secrets.

Fields outside the profile are absent. Before enabling any of these fields specify source, privacy limits and native tests.

- A parent requires a verified event-time TGID with declared namespace. Never use old_pid. For user.uid and user.gid, zero is valid. Specify real versus effective credentials and user namespace. Names can truncate. A filename can describe a script, relative path or descriptor. Mark truncation and encoding loss explicitly or omit with status. No canonical path, principal or file identity inference.
- Future process.entity_id and user.id are opaque. Require endpoint, boot, namespace and lifetime evidence before asserting process relationships. Never join by PID or hostname alone. Hostname, OS release and kernel version require an approved purpose. Define enrollment authority for endpoint_id and agent_id. The receiver supplies tenant context and ingested_at. A payload organization_id has no authority.
- An optional event timestamp requires paired monotonic and realtime samples, bounded skew, uncertainty and quality estimated_utc. Recalibrate after suspend or clock steps. Omit unreliable estimates. Other platforms may have other clocks. Never interpret uptime as Unix time.

## Bounds and evolution

Proposed 0.x limits are 4096 encoded bytes including LF, 8 nested containers, 64 keys per object, 128 UTF-8 bytes per key and 256 per decoded string. Apply byte caps before expansion. No arrays in 0.1. Require valid UTF-8, exact case, unique decoded keys at every depth, a single object, valid integer syntax and escaped controls. Reject ambiguous aliases and invalid Unicode escapes. Default [Go JSON decoding](https://go.dev/src/encoding/json/encode.go) needs additional checks for these [interoperability risks](https://www.rfc-editor.org/rfc/rfc8259.html#section-4).

- Same major versions preserve required fields, units, enum meanings, shapes, limits and defaults. Minor changes add only optional fields safe to ignore. A newer reader accepts an older record without inventing missing values. An older reader skips bounded optional additions from a newer minor, including their status paths. Never forward unvalidated additions into logs or decisions. Producers emit only allowlisted fields.
- Reject missing required data, conflicts, unknown closed enum values, unsupported event types, extension versions or major versions with distinct reason counts. Changes requiring new interpretation need a new profile or major version. Apply these rules even to draft 0.x fixtures. No silent down-conversion.
- Preserve original IDs through migrations and retries. Maintain golden fixtures and reader tests in both directions for every supported pair. Define migration, support window and retirement before breaking external readers. Document lossy exports.
- Add typed file, network, container, policy or platform data only after defining semantics. If protobuf is adopted, assign stable field numbers and [reserve removed numbers and names](https://protobuf.dev/programming-guides/proto3/#reserved). Test wire compatibility separately.

[OCSF Process Activity](https://github.com/ocsf/ocsf-schema/blob/main/events/system/process_activity.json) provides a class and activity model for interoperability. [ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) distinguish category, action, outcome and ingestion. Borrow these distinctions. A Linux image change can happen repeatedly within one process. Require mapping fixtures that preserve this nuance, clock quality and missing values before claiming compatibility with either standard or OpenHomeSIEM.
