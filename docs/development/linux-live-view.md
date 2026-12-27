# Private Linux activity viewer

Use this workflow only on an authorized disposable Ubuntu lab guest. The standard console has no live source until one is attached. A sample dashboard never acquires this feed.

## Reading the view

Open **Live logs** in the enrolled analyst or administrator console. The endpoint UUID identifies the active feed. Select an event to keep its details visible while new rows arrive. **Follow newest** resumes selection. Filter by execution, process lifecycle, file or network, then search by name, PID, account, address or identifier. **Verified tests** pins up to seven matched observations from the initial controlled exercise.

- The time column uses UTC receipt at the sensor. Expand event identifiers for the kernel monotonic timestamp. Process exec filenames may be relative, truncated by upstream semantics or unavailable. Task names can differ from filenames. Real UID/GID are numeric. Local account names come from a guest account snapshot.
- The viewer links process images by session, lifetime identifier, PID and monotonic order. It follows up to eight observed ancestors. Missing observations and PID reuse can interrupt the chain. The last observed exec describes that time only. File and socket rows can therefore show earlier process context. Termination carries exit code or signal when available.
- Raw argument vectors and environment variables never enter the view. A test command appears only when the fixed workload reports an approved command and the kernel execution matches the parent, PID, executable and monotonic interval. Arbitrary command lines remain excluded by the privacy requirement.
- File observations include access mode, device and inode. Stream connection observations include peer address, port and Linux error when available. Only the dedicated workload cgroup is in scope. The first session uses a temporary file and a loopback-only connection. Other executions observed during setup can include collector administration processes.
- The view holds 500 recent records, up to 500 process identities and the bounded test examples in memory. Older rows removed from the display are counted separately from sensor failures. Readiness waits for a non-root UID, empty capability sets and no-new-privileges. The collector runs for 120 seconds per session, with short gaps. On disconnect, sample delay or session end, check the state indicator before interpreting the last known counts.

## Operator setup

Use a fresh private console state directory and the [console enrollment procedure](layer8-console.md). Enroll a separate relay for the exact tenant and endpoint. Create a dedicated client identity for each operator. The server must be valid for loopback. The launcher requires the registered relay, its private key and the server trust chain. It takes the leader lock and serves the console itself. Do not start another instance on the same state.

Follow SECURITY.md for artifact provenance and privilege review. Build on the development server. Independently confirm the guest host key, disposable VirtualBox identity, Ubuntu version, BTF, cgroup v2, tracefs, sudo access, clock and active user systemd manager. Choose a fresh eight-character alphanumeric tag. Stage only the verified agent on the guest at `/usr/local/lib/watchpost-detail-$TAG/agent`, owned by root, with immutable-to-user parent directories and no file capabilities. Check SHA-256 against the local build. Arrange cleanup on termination, including a guest-side expiry fallback. Never enable execution on a protected mount.

The following example uses a single session. Use canonical UUIDv4 identifiers from enrollment. The digest is the verified 64-character lowercase SHA-256. The supervisor script is passed as the test input over pinned SSH. The private event pipe is the trusted boundary between supervisor and viewer. Do not connect an arbitrary input source. No operator or relay keys go to the guest.

```bash
umask 077
ulimit -c 0
set -o pipefail
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=7 \
  -o ServerAliveInterval=8 -o ServerAliveCountMax=2 "$GUEST" \
  python3 -I -B - "$ENDPOINT" "$TAG" "$DIGEST" 1 <tools/live_view/guest.py |
  python3 -B -m tools.live_view.serve \
    --state "$STATE" --tenant "$TENANT" --endpoint "$ENDPOINT" \
    --cert "$SERVER_CERT" --key "$SERVER_KEY" --ca "$CLIENT_CA" \
    --server-ca "$SERVER_CA" --relay-cert "$RELAY_CERT" --relay-key "$RELAY_KEY" \
    --port 9444 --sessions 1 --linger 60
```

The launcher accepts 1–30 sessions, a dedicated input pipe and at most 300 seconds of post-run viewing. Health samples receive verified mutual TLS acknowledgments. Rows are volatile by default. Optional history is independent of durable Layer 2 ingestion. The authenticated console exposes the feed only to the matching tenant's analysts and administrators while the endpoint is enrolled and active. Opening the page is audited.

An optional `--socket "$PRIVATE_DIR/view.sock"` starts a separate read-only owner view in a mode-0700 directory. This option delegates access to the local account and its SSH access. It does not use console roles or operator audit and must remain disabled for multi-user or production deployments. Forward only to loopback on a trusted single-user workstation. Do not expose it on the LAN. It accepts the exact HTTP host `127.0.0.1:8787`. Closing the tunnel ends that workstation's access.

Check the final session count and reconciled exit on both ends, verify transient units have ended and remove only the staged guest artifact and its empty directory. Review missing rows, scope errors and interruptions before relying on any observations. A stopped service or an unreachable VM cannot attest to ongoing collection.

## Encrypted history

For a single authorized lab endpoint, add `--history "$HISTORY" --history-key "$HISTORY_KEY"` to the viewer command. Use a dedicated owner-only directory (0700) and a separate owner-only regular file (0600) containing 32 random bytes. Keep both outside the checkout. For a new deployment, set the two paths under trusted private parent directories and run the following once. Preserve the key for subsequent runs.

```bash
umask 077
mkdir -m 700 -- "$HISTORY" &&
python3 -I -B -c 'import os, sys
with open(sys.argv[1], "xb") as f:
    f.write(os.urandom(32))' "$HISTORY_KEY"
```

Each validated event is committed to SQLite with FULL synchronization before display. AES-256-GCM authenticates the encrypted body with the tenant, endpoint, event ID and sequence. Event IDs, order, lengths and database metadata remain visible. An exact retry retains one saved row. Conflicting content, storage errors or capacity exhaustion interrupt collection. The viewer keeps the last confirmed rows visible for the configured linger period. Check the supervisor exit and session counters. Earlier memory-only activity cannot be recovered.

Use **History** to open the newest 100 records, then **Older** and **Newer** to navigate a stable set. Search applies to the current page. Select **History** again to include recent arrivals. Session examples matched later are not backfilled. One writer per directory, up to 50,000 events, a 65,536-page database limit, 16 KiB per serialized row and a 128 MiB pre-write free space check. Leave room for the rollback journal and other writers. No automatic pruning or whole-database rollback protection is provided. History is separate from the console state backup. Protect the key and database separately under the lab retention policy.

After the viewer exits, reopen the history read-only with the same enrolled console state, tenant and endpoint. The console itself still writes session and audit records.

```bash
python3 -B -m console.server --state "$STATE" serve \
  --cert "$SERVER_CERT" --key "$SERVER_KEY" --ca "$CLIENT_CA" \
  --review-history "$HISTORY" --history-key "$HISTORY_KEY" \
  --tenant "$TENANT" --endpoint "$ENDPOINT"
```

Sign in as a matching analyst or administrator and choose **Live logs**. **History only** identifies a saved session. Console page reads are audited. The optional private SSH socket also grants history access to its owner during a live run and bypasses console identity checks. Keep that socket disabled when per-operator authorization is required.
