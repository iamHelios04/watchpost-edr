# Layer 7 offline task governance

Watchpost compares two sources. A trusted runtime authority signs a declaration of which process was assigned a task and what file access and network connections were approved. An encrypted receiver snapshot supplies the activity that Watchpost observed. The analyst gets an auditable JSON timeline with a separate outcome, attribution and scope verdict for each observation. This workflow uses no AI model or provider account.

## Runtime handoff

Use one collector session from a stopped or consistently restored registry store. Obtain its scoped digest using the receiver's `-behavior-tenant` description mode. The trusted runtime integration must obtain the endpoint's session ID, stable process entity ID, PID and task start/end in the same Linux monotonic clock as the sensor. It must obtain the process binding from its trusted launcher or supervisor and maintain records of overlapping tasks. An arbitrary payload emitted by the observed agent is insufficient evidence. Issue the declaration after the task and snapshot are closed, only after checking those runtime records and the approved policy. The signature authenticates the issuer's assertion. Evidence alone cannot prove whether the issuer's assertion is correct.

Use `WP-TASK-1` and the field order below. Whitespace between JSON tokens is accepted. Unknown, duplicate, missing or differently ordered keys are rejected. Task windows include their start and exclude their end. Monotonic nanoseconds and inode are decimal strings. Use exact device and inode values in the observed namespace and exact canonical IP, port and IPv6 scope values from the approved policy. Use empty arrays when a policy grants no file or peer access.

```json
{
  "version": "WP-TASK-1",
  "tenant_id": "00000000-0000-4000-8000-000000000001",
  "endpoint_id": "00000000-0000-4000-8000-000000000002",
  "session_id": "00000000-0000-4000-8000-000000000003",
  "dataset_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "tasks": [
    {
      "task_id": "00000000-0000-4000-8000-000000000004",
      "pid": 4200,
      "process_entity_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "start_ns": "1000000000",
      "end_ns": "8000000000",
      "allowed_file_access": [
        {"device_major": 8, "device_minor": 1, "inode": "333", "access": "read"}
      ],
      "allowed_connect_peers": [
        {"address": "192.0.2.9", "port": 443, "scope_id": 0}
      ]
    }
  ]
}
```

Keep the signing key separate from the observed agent. Use a dedicated Ed25519 runtime authority and sign the exact declaration bytes. Provision its public key to the analyst through a trusted administrative channel, scoped to the intended tenant and endpoint. Do not accept a replacement public key bundled with an untrusted declaration.

```sh
openssl pkeyutl -sign -rawin -inkey "$RUNTIME_SIGNING_KEY" -in tasks.json -out tasks.sig
```

## Run a review

```sh
make build-receiver
umask 077
mkdir -m 700 -p "$HOME/watchpost-task-audit"
set -C
build/helios-labreceiver -task-tenant "$TENANT_UUID" -endpoint-id "$ENDPOINT_UUID" \
  -state "$SNAPSHOT_ROOT" -storage-key "$RECEIVER_KEY_FILE" \
  -task-declaration tasks.json -task-signature tasks.sig -task-authority "$TRUSTED_PEM" \
  -investigation-audit "$HOME/watchpost-task-audit" > task-review.json
```

The report references the exact event ID and SHA-256 of each source record, the dataset digest, the declaration digest and the signing public key digest. It covers observed process activity, file activity with file identity and connect events in the declared Linux session. A process row shows observed activity without a scope verdict. A failed connect can still be outside the declared scope. The report preserves the event's original outcome.

A task binding requires the same PID and stable process identity inside exactly one signed window. Unavailable identity, PID reuse, an unmatched window and overlapping assignments all yield unknown scope. Events from other sessions are excluded. File verdicts compare device, inode and access mode. File identity can be reused and cannot prove a path, file contents or access after inode reuse. A peer match describes the captured IP, port and scope. This does not identify a service behind that address or the data exchanged. Capture continuity is unknown.

The invocation is read-only against the evidence partition and logs report access to a separate private audit directory. Output contains operational metadata. Protect it and archive or rotate audit files under your local retention policy. The input bounds are 128 KiB per declaration, 64 tasks, 64 file and peer entries each per task and 4,096 snapshot records. The deadline is checked before export and during supported writes. Host filesystem operations rely on responsive storage.

## Acceptance and remaining work

`python3 -B tests/integration/layer7_tasks.py` exercises a synthetic signed publisher against an ephemeral encrypted loopback receiver. It verifies read-only review, event hashes, exclusive windows, overlap, PID reuse, missing identity, file modes, peer matches, snapshot binding, signature failures and audit receipts. A production launcher or agent-runtime integration still needs to demonstrate independent task provenance, key custody and revocation, task-window accuracy and reliable capture on a native deployment. The report does not infer attribution for child processes, worker reuse within undeclared concurrent tasks, or activity off-host. Live alerting and enforcement require separate acceptance, supported controls and approval. No vendor agent connector is bundled.

## Independent approval and launch review

Use the managed path for a dedicated Linux worker. The approval authority signs file and peer scope before launch. The supervisor verifies the exact approval against a separately provisioned public key and the expected tenant, endpoint, session and task. It records PID, monotonic start and end, wall-clock seconds and the approval digest. Its separate runtime key signs the launch receipt. The receiver joins that receipt to one observed create, exec and exit in the same session with matching process identity and strict timestamp order. Missing or repeated lifecycle events prevent export.

The supervisor adapter in [task_runtime.py](../../tools/task_runtime.py) accepts callbacks from an existing trusted supervisor. Supply a dedicated Ed25519 approval key in PEM, an independently selected scope tuple, a persistent private claims directory, a launch callback returning a fresh Python Popen, a bounded wait callback that reaps the child even on failure, and a signing callback returning 64 raw Ed25519 signature bytes. Keep private keys outside the worker account and environment. Retain the returned exact receipt bytes and signature in private storage. The adapter records no command arguments or prompt. OpenSSL is required on the supervisor. Never derive a command from a received policy or sensor event.

Use the [native fixture](../../tests/integration/layer7_native.py) for executable examples of all three documents. Use the field order below and the same file and peer entries as WP-TASK-1.

- WP-TRUST-1 uses version, tenant_id, endpoint_id, authorities. Each authority contains public_key_hex (32 raw public key bytes as lowercase hex), role (approval or runtime), valid_from, valid_until and revoked. Provision this registry independently under administrative control. Up to 32 entries support overlap during rotation. Each key can occur once. Both keys must have been valid at launch and remain valid at review. Mark an old key revoked or remove it to reject subsequent reviews using it.
- WP-APPROVAL-1 uses version, tenant_id, endpoint_id, session_id, task_id, valid_from, valid_until, allowed_file_access and allowed_connect_peers. Validity uses integer Unix seconds, an exclusive upper bound and a maximum of 24 hours. Require a fresh task UUID per launch. The supervisor consumes the scoped task ID before launch using a synced exclusive file, including on failed attempts. Use one supervisor-owned mode-0700 directory on persistent storage. Each directory holds 4,096 claims. Retain claims while approvals could be valid. Directory replacement, rollback and multiple independent supervisors require external coordination.
- WP-LAUNCH-1 uses version, approval_sha256, pid, start_ns, end_ns, started_unix and finished_unix. The adapter generates these fields. The file and peer policy comes exclusively from the approved document.

```sh
umask 077
set -C
build/helios-labreceiver -task-tenant "$TENANT_UUID" -endpoint-id "$ENDPOINT_UUID" \
  -state "$SNAPSHOT_ROOT" -storage-key "$RECEIVER_KEY_FILE" \
  -task-trust "$ADMIN_REGISTRY" -task-approval approval.json \
  -task-approval-signature approval.sig -task-declaration launch.json \
  -task-signature launch.sig -investigation-audit "$HOME/watchpost-task-audit" > managed-review.json
```

Require WP-MANAGED-1 and managed_proof in downstream workflows. Legacy pinned-key reviews have a different trust model. The signed launch can be reviewed against successive snapshots. Each export pins the actual dataset, launch, policy, registry, signing identities and output through the local audit. The receipt does not authenticate the completeness of the snapshot. The reviewer must independently protect the local account, registry freshness, clock and evidence source. The managed report limits rows to the observed worker lifetime. Pre-exec activity remains unattributed. Counts cover the released rows only. Child activity, multiplexed workers, provider permissions and interactive approvals require separate runtime evidence.

### Linux reproduction

After building the agent and receiver, run the following only on an authorized Linux lab host with cgroup v2 and BPF access. Substitute a regular test account and its installed CLI. The fixture uses temporary signing keys, an isolated file cgroup, local TLS, a temporary worker home and a version query. It discards unrelated host events and deletes its temporary state.

```sh
sudo python3 -B tests/integration/layer7_native.py helios /home/helios/.local/bin/codex
```

On Ubuntu kernel 6.8.0-155-generic the fixture retained 35 observations for a Python read/write control and 13 for Codex CLI 0.177.4 in version mode. Both collectors reconciled counts and detached. The receiver rejected a missing exit and either revoked key. The supervisor rejected altered approval bytes before invoking the worker. The Python fixture supplied the known file verdicts. Interactive AI work, production signer custody, registry distribution and rollback resistance, sustained workload latency, live alert delivery and fleet false-positive rates remain open.
