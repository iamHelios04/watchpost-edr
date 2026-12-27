# Layer 3 Linux detection

Layer 3 evaluates a verified copy of one endpoint's stored events. A rule match produces a finding with a triage priority, a rule revision and references to the observations that triggered it. For example, an execution from a temporary directory produces a low-priority finding. If the same process then connects to a unicast address within one minute, the report also includes a high-priority finding referencing both events. The connection can be to an internal service. Neither observation establishes malicious intent.

## Run an investigation

On the analysis host, build the receiver with `make build-receiver`. Use a stopped registry store or a consistent offline copy made with the [Layer 2 backup procedure](layer2-private-lan.md). Supply the tenant and endpoint UUIDs from the operator's trusted inventory. The registry writer binds both IDs and the record name to each encrypted record. The original single-endpoint store uses a different encryption scope.

```sh
umask 077
build/helios-labreceiver -detect-tenant "$TENANT_UUID" -endpoint-id "$ENDPOINT_UUID" \
  -state "$SNAPSHOT_ROOT" -storage-key "$RECEIVER_KEY_FILE" > findings.json
```

Check the command's exit status before using the report. Use a fresh output path in a private directory for each investigation. Keep the report alongside the snapshot identifier and access controls. A successful scan emits one JSON document on stdout. Invalid input, an active writer, partial staging, a wrong key or damaged ciphertext causes the command to fail. The scan uses an exclusive lock for its partition, opens no listener and leaves the source records in place.

## Rules in revision 1

| Rule | Condition | What to review |
| --- | --- | --- |
| WP-LNX-001 | Successful exec reports a clean absolute filename under `/tmp/`, `/var/tmp/` or `/dev/shm/`. | Build and installation tools can run there. The reported filename is lexical. Its inode and canonical target are unknown. |
| WP-LNX-002 | A successful memory-protection request includes both write and execute permission bits. | Check whether the process is a JIT or runtime that legitimately requests those permissions. The event does not establish that code ran. |
| WP-LNX-003 | A credential commit observes a change from a nonzero effective UID to zero. | Privileged helpers can cause this transition. The observation concerns the task at the commit boundary. |
| WP-LNX-004 | After a temporary-path exec, the same identified process successfully connects to a global-unicast address within 60 seconds. Private LAN addresses qualify. | Inspect both source records, the peer and the workload. Failed or pending connections do not satisfy the rule. |
| WP-LNX-005 | A shell exec identifies a parent whose earlier observed exec reported `/usr/sbin/nginx`, `/usr/sbin/apache2` or `/usr/sbin/httpd`. | Verify CGI, maintenance and service configuration. The shell list covers sh, bash and dash under /bin and /usr/bin. Other spellings and unobserved worker lifetimes can be missed. |

## How to interpret a report

- `rules_evaluated` records the catalog used even when the result is empty. `events_by_type` describes the input. The missing-field counters identify execs without filenames and exec/connect events without process identities.
- Findings carry evidence IDs, hook sources, kernel monotonic timestamps and UTC receipt times. Use the event IDs in the same tenant and endpoint snapshot to retrieve details. The report omits raw paths, credential values and peer addresses.
- Correlation uses capture time within a collection session. PID and process lifetime identity must agree for the connection rule. The parent rule requires both the parent PID and parent lifetime identity. Observed creation, image replacement or exit invalidates remembered images for that PID. Equal timestamps never establish a sequence.
- Reordered input and byte-identical retries produce the same finding IDs. The ID includes tenant, endpoint, session, rule revision and ordered evidence IDs. Conflicting bytes under a reused event ID invalidate the input.
- `capture_continuity` is unknown because this snapshot contains event records and no independent coverage witness. An empty finding list only describes the supplied evidence and five rules. Triage priorities are review suggestions. The engine takes no action on workloads.
- Each invocation handles at most 4,096 records of up to 4,096 bytes, using one endpoint partition in memory. Analysis runs offline, so changes after the snapshot require a new scan.

## Reproduce the lab evaluation

```sh
make verify build-receiver
python3 -B tests/integration/layer3_snapshot.py
```

The tests exercise positive rule matches, benign controls, missing identity, PID reuse, parent mismatch, reverse order, equal timestamps, the 60-second cutoff, image replacement, session changes, conflicting retries, malformed evidence and a full 4,096-record benign input. The encrypted-store tests reject active or tampered stores and compare source ciphertext before and after a scan. The loopback exercise ingests two synthetic events in reverse capture order plus a retry. It checks both expected findings, their evidence references and byte-identical repeat reports.

These checks establish functional behavior on controlled examples. Operational precision, recall and false-alert volume need a representative labeled dataset, including legitimate deployments, interpreters and service automation. Continuous alert delivery, analyst dispositions and a production rule rollout process are outside this offline implementation.
