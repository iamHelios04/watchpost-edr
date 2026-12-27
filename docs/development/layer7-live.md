# Layer 7 live Linux task review

The Linux supervisor can now review activity during a dedicated task. Live findings are provisional. Retain the completed launch receipt and run [managed review](layer7-governance.md#independent-approval-and-launch-review) against the receiver snapshot to check the final worker lifetime. The sensor remains audit-only.

## Supervisor setup

1. Start a trusted local Linux sensor with lifecycle, process identity, scoped file I/O, scoped network and connect-result collection. Keep the worker unable to write the sensor pipe or access signer keys. Begin buffering sensor output before launching the worker. Retain event bytes in the normal collection path. Track the separate health stream, lost events and failed consumers independently.
2. Supply the existing supervisor's `supervise` function with an `on_start(body, signature)` callback. Persist these bytes in dedicated private files. WP-START-1 binds the approval digest, PID and start times with zero end times. The callback runs after launch, so an unavailable observer must be recorded as a coverage failure. Use a dedicated single-exec worker. A task ending before review can still be replayed while the signed window is valid.
3. Pass the approved session's buffered and continuing NDJSON to the receiver through a trusted pipe in sensor order. Preserve original bytes, including newlines. Close input after draining the worker and observed child exits. Check both process statuses. A partial stream or absent exit requires investigation. The input pipe is a local trust boundary. Signed task metadata does not authenticate arbitrary event files.
4. Store provisional output in the bounded journal or an authorized consumer. A local receipt directory records each signal before the receiver releases it. The supervisor must monitor storage capacity, archive evidence and ensure backpressure does not interrupt endpoint collection. The receipt contains scoped event metadata, without raw event lines, prompts or command arguments.

### Signed trust updates

Provision a separate administrator Ed25519 public key and an independently controlled minimum revision. Sign the exact WP-BUNDLE-1 JSON bytes with the administrator key. Use canonical field order as in the [native example](../../tests/integration/layer7_native.py). The required fields are version, revision, valid_from, valid_until and registry. The registry is the existing WP-TRUST-1 object. Validity is limited to 24 hours. Provide the binary detached signature beside the bundle with suffix `.sig`. Advance the local revision floor when deploying a new revision. Replacing a running stream's bundle stops export on the next signal or final check. Restart with the new policy and record any gap.

Production management must control these flags, protect the local clock, distribute fresh bundles, prevent rollback of the revision floor and retire old keys. The legacy pinned and local registry modes remain available for compatibility. An operator able to change the invocation can choose a weaker mode. Enforcement of organization-wide settings belongs to the management plane.

### Local pipeline

Use dedicated supervisor-owned 0700 directories and a separate private 32-byte journal key. Keep keys outside the worker account. Set the variables from protected supervisor configuration. The example reads a pipe on standard input.

```bash
set -o pipefail
umask 077
build/helios-labreceiver -task-live -task-tenant "$TENANT" -endpoint-id "$ENDPOINT" \
  -task-root "$ADMIN_PEM" -task-min-revision "$FLOOR" -task-trust "$BUNDLE" \
  -task-approval "$APPROVAL" -task-approval-signature "$APPROVAL_SIG" \
  -task-declaration "$START" -task-signature "$START_SIG" -investigation-audit "$AUDIT" |
python3 -B tools/task_journal.py "$JOURNAL" --tenant "$TENANT" --endpoint "$ENDPOINT" \
  --key "$JOURNAL_KEY" store
```

WP-LIVE-1 records include event identifiers, exact input digests, creation evidence, outcomes and policy comparisons. A descendant requires a matching parent entity and PID at creation. Its task verdict remains unknown. A separate comparison shows how the descendant's activity relates to the root policy. Inspect the source record by event ID for file identity or peer. Read/write vector operations use inode, device and access mode. Rename, unlink and socket-only observations lack a sufficient policy binding and yield unknown scope. Byte counts appear only where the sensor supplies them. Pending connections are attempts. They do not prove a completed connection or disclosure.

A stream holds up to 65,536 distinct post-start session records and 1,024 workers. Invalid input, inconsistent identity or time ordering, exceeded bounds and incomplete lifecycle produce a failed review. Missing child creation can leave a descendant invisible. An exported receipt confirms output completion, while sensor continuity still depends on health evidence. A regular file or pipe without deadline support depends on the host's responsiveness. Bound the supervisor lifetime externally.

### Permission evidence

The [Codex observer](../../tools/codex_permissions.py) embeds in a trusted **app-server client**. Construct `Permissions((tenant, endpoint, session, task), journal.append)`. Feed each original outbound JSON-RPC object to `client`, each inbound object to `server`, and call `finish` on closure. Use one observer per dedicated thread. Treat observer exceptions and unresolved requests as coverage failures. It selects the initial effective sandbox and approval policy, pairs supported command, file and permissions requests with client decisions and discards prompt and command contents. It does not reconstruct grant details, later permission changes or human identity from client decisions. The independent signed task policy remains authoritative. Existing interactive CLI sessions require a cooperating client. [Codex app-server protocol](https://developers.openai.com/codex/app-server/)

### Storage and delivery

The private SQLite journal limits each tenant and endpoint to 8,192 records per archive, 4 KiB per record. Its HMAC chain and authenticated receipt markers detect unauthorized changes when the key is protected. Save the returned checkpoint separately. Supply it to `Journal.verify(anchor)` or `Journal.drain(deliver, anchor)` to detect truncation. The CLI checks internal integrity. A local owner with the key can rewrite evidence. Protect the directory with volume encryption and retain checkpoints under independent control. Archive acknowledged records before rotating a full journal. Full storage fails visibly.

```bash
python3 -B tools/task_journal.py "$JOURNAL" --tenant "$TENANT" --endpoint "$ENDPOINT" \
  --key "$JOURNAL_KEY" drain --host "$HOST" --port "$PORT" --ca "$CA" \
  --cert "$CLIENT_CERT" --private-key "$CLIENT_KEY"
```

Each drain processes up to 128 pending records. Schedule drains independently of ingestion. On outage retry with backoff. The destination must authenticate and authorize the client certificate for its scope, deduplicate the Idempotency-Key and durably store the exact POST body at /v1/governance/events. Return HTTP 200 with compact JSON containing event_id equal to the idempotency key followed by sha256 of the body, with no trailing whitespace. Crashes after remote commit may repeat delivery. The Linux lab includes a loopback test receiver. A production destination and SIEM connector remain external integration gates.

## Acceptance evidence and boundaries

| Area | Verified locally | Remaining gate |
| --- | --- | --- |
| Permission capture | Codex CLI 0.177.4 app-server ephemeral thread returned readOnly and on-request. Synthetic approval reply exercised decision pairing | Real interactive decisions and permission changes across supported agents |
| Live review | Worker write observed before exit. Child write linked by creation with unknown task. Blocking connection and pending connect classified separately | Sustained service, out-of-order delivery, child delegation and shared workers |
| File and network | Linux file read, write and connect controls. Unit coverage of vector I/O policy | Sensitive data classification, verified paths and actual exfiltration evidence |
| Administration | Signed revision floor, expiration, role separation, revocation and substitution checks | Fleet policy distribution, key custody and rollback protection |
| Evidence and alerts | Journal restart, corruption, external checkpoint, TLS 1.3 mutual authentication, lost acknowledgment and one remote copy | Independent retention, production receiver, continuous delivery and SIEM acceptance |
| Accuracy and scale | Labeled local controls and a one-minute journal run | Representative false-positive and miss rates, long-duration and fleet benchmarks |
| Other platforms and response | Linux audit-only | Native Windows and macOS testing, third-party runtime adapters, separately authorized prevention and recovery |
| Analyst administration | Machine-readable events and local audit | Layer 8 console, enterprise roles and delegated tenant administration |

The native test ran on kernel 6.8.0-155-generic. The Python workload produced 75 root worker records and a separately observed child write. Codex version mode produced 13 root records. The Codex app-server experiment started a thread without issuing a model turn. No provider credentials were required.
