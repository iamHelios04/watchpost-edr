# Encrypted offline lab spool

Build the local tool with `go build -o build/helios-labspool ./cmd/labspool`. The agent keeps its local pipe interface. An authorized lab operator can consume that pipe separately with labspool. The spool requires a dedicated existing 0700 directory owned by the caller and a 32-byte AES key from a trusted supervisor on an inherited read-only pipe. The operator supplies the same key after restart. Key distribution, rotation, retention scheduling and enterprise custody remain open.

The tool authenticates and encrypts each validated line using Go AES-GCM with random nonces and binds ciphertext to the record name. Directory locking prevents competing tool instances. Append syncs the file, atomically renames it and syncs the directory. The logical ciphertext byte limit and record limit reject overflow. Replay preserves the original event ID and leaves the record in place. A trusted operator acknowledges only after the downstream acceptance criterion is satisfied. Explicit expiry removes beyond-retention records and reports a count. The tool stops replay of expired records. It has no background retention process.

Local tests passed for restart, encryption, wrong key, quota, incomplete write recovery, repeated replay and explicit acknowledgment. The first fixture failed the private-directory check because it used the test framework's directory directly. The corrected fixture uses an owned 0700 subdirectory. Hard power interruption, physical disk exhaustion, representative throughput and managed key custody remain pending. [Go AEAD API](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce)

### Linux process and filesystem fault tests

A killed child left one durable accepted record and a partial write. Reopening recovered precisely the partial stage, preserved the committed ciphertext and accepted the retry. In a private mount namespace the 64 KiB tmpfs fault test obtained actual ENOSPC during append. Returning freed space, reopening and replaying delivered both records. Persistent disk, reboot and physical power interruption remain open. [Fault fixture](../../internal/spool/spool_fault_linux_test.go)

The process-kill fixture also passed on the host's ext4-backed temporary directory. It recovered acknowledged data after the child process died and the spool reopened. This exercises application crash handling on a persistent filesystem. Kernel crash, disk-cache behavior, reboot and power-loss verification require a disposable boot target with a separate test volume and an external interruption controller. Never interrupt the development host for that test.

### Continuous local exec collection

The durable lab unit supplies one 32-byte key through systemd `LoadCredential=` from a root-only file. The normal startup path verifies the active signed release before executing the collector and opens a matching private systemd state directory. Each complete line must match the endpoint UUID and the collector's readiness session before the supervisor appends it. The supervisor counts a record only after the encrypted file and directory entry are both synced. It emits counts and session IDs in the final JSON receipt. Event content remains in the encrypted spool.

The writer holds the existing directory lock for the session. Stop the writer before using the existing replay, send, acknowledgment or retention commands. The local bound is 4,096 records or 16 MiB of ciphertext, whichever is reached first. Replay age is seven days in the unit's operating profile. A capacity or I/O error preserves existing records, ends the session, classifies the failure and marks the remaining interval unknown. The failed append is unconfirmed because some storage errors can surface after rename. After a hard crash the manager's failure record and the absence of a terminal receipt mark an unknown interval. Restart reopens and authenticates existing records with the same key. A blocked filesystem sync can still delay exit until the kernel releases it.

The signed release expiry limits each invocation. Rotating the signed release requires a planned stop, verify, activate and restart. Use the same spool key across a restart or signed binary update. Managed live delivery remains pending. [Verified guest results](linux-layer1-completion-audit.md)

### Offline key rotation

Stop the durable writer. Keep both old and new 32-byte keys in protected operator custody on persistent storage. Run the signed release's `helios-labspool -directory <state> -max-records 4096 -max-bytes 16777216 -max-age 168h -key-fd <current-read-fd> -next-key-fd <replacement-read-fd> rotate-key` as the spool owner. Supply both keys through dedicated inherited read-only pipes. The utility rejects a concurrent writer, verifies every record and atomically replaces old ciphertext under its existing name. Event IDs, timestamps, age, ordering and total committed quota are preserved. The filesystem must have room for one encrypted staging record.

If interrupted, leave the writer stopped and retry with the same keys in the same order. Success means every record can be opened with the replacement key. Install the replacement systemd credential source atomically on its own filesystem, sync that file and its parent, then restart and verify replay. Retire the old key under the operator's custody policy after verification. Keep backups and restored copies paired with their corresponding keys. Managed escrow and unattended rotation are separate acceptance gates.

### Concurrent lab delivery

In the optional loopback delivery profile, one sender reads the oldest pending entry and releases the spool lock before network I/O. The collector keeps appending. The sender verifies the acknowledgment against the event ID and digest of the exact serialized record. The spool removes the record and synchronizes its directory after receipt validation. A retry sends the same bytes under the same event ID. The receiver must preserve durable idempotency for the replay horizon.

The receipt separates local persistence, verified peer acknowledgments, synchronized removals and unconfirmed attempts. Temporary failures back off from 250 ms up to five seconds. A permanent HTTP refusal, expired oldest entry or failed local retire blocks the worker and preserves any other evidence for operator disposition. Unresolved attempts may already have been accepted on the receiver. On restart, any record retained locally can be replayed. Queue exhaustion still stops collection and reports the unknown tail.

Specify `-spool-max-records`, `-spool-max-bytes` and optionally `-spool-reserve-bytes` with the durable supervisor. Existing lab defaults are 4,096 records and 16 MiB. The supported configuration ceiling is 50,000 records and a 1 GiB ciphertext limit. The free-space reserve checks available filesystem blocks before each append. The actual allocated space depends on filesystem block rounding and metadata. Use a dedicated quota or volume if the deployment requires a strict physical footprint. The VM's two-hour profile uses 50,000 records, a 256 MiB ciphertext ceiling and a 512 MiB free-space reserve. It independently checks allocated spool usage against its 256 MiB test budget. [Guest procedure](linux-virtualbox-acceptance.md#concurrent-guest-delivery)

### Operator recovery and retained ancestry

Stop writers first. With the same dedicated key pipe, limits and retention age as the source, labspool -directory SOURCE -recovery-dir EMPTY -key-fd FD recover opens two different private 0700 directories under exclusive locks. It authenticates and re-encrypts valid published records with the same key and original event IDs and timestamps. The source is untouched. Any rejected, expired or staged entry produces a partial report and a nonzero exit. A failed destination may contain valid copies. Review the receipt before any separate replay and avoid concurrent delivery from two copies. The command cannot reconstruct damaged plaintext or determine whether authentication failed due to an incorrect key.

labspool -directory SOURCE -key-fd FD lineage EVENT_UUID emits a bounded chain of recorded parent observations for an identified exec or creation. Use a private output pipe. The chain is limited to 64 observations within the same endpoint and session. Lookup uses entity identifiers, corroborating PID and prior monotonic timestamps. Missing, ambiguous, inconsistent or cyclic evidence terminates the query. Acknowledged or expired records are not a permanent history. As with ordinary replay, opening the normal spool may recover a staging file.

## Optional process history after acknowledgment (implementation pending validation)

The durable lab launcher accepts `-ancestry-history-dir ABSOLUTE_DIR` only alongside delivery, `-durable-lifecycle` and `-durable-ancestry`. This is disabled by default. Provision a separate empty private directory owned by the service (0700), a unique random 32-byte systemd credential named `history.key`, and an authorized retention policy. Never point this option at the live spool. Do not reuse the delivery key. No packaged unit enables history.

The sender waits for a verified acknowledgment, then retains identified minimal creation, execution and termination records before retiring the queue entry. Other activity is excluded. History preserves the authenticated enqueue timestamp. Its rolling limits are 4,096 records, 8 MiB of ciphertext and 24 hours since enqueue, whichever is reached first. Directory and filesystem overhead are additional. The source queue's free-space reserve also applies here. The drain checks expiry on startup and periodically during operation. Stopping the service suspends deletion until a subsequent drain or query. The terminal receipt distinguishes retained, expired, capacity-evicted, too-old and unidentified events, with remaining usage.

A history write or expiry failure stops draining and reports history_write or history_prune. The original queue entry remains pending if archival failed after a remote receipt. Collection can continue up to the configured queue limits. Investigate the history directory, credentials and free space before restarting. A retry may reach the receiver again. Deduplication by event ID and digest remains necessary. History is supplementary and cannot establish completeness after eviction, outages or capture loss.

### Offline lookup

Stop the lab service first. Supply the original history credential using a private inherited pipe, never an argument or environment variable. The lookup directory must be dedicated to this endpoint. Queries apply expiry and may remove expired records. Handle output as private telemetry.

```sh
helios-labspool -directory "$history" -history-endpoint "$endpoint" -key-fd 3 history-lineage "$event_id"
helios-labspool -directory "$history" -history-endpoint "$endpoint" -key-fd 3 history-parents "$event_id"
```

Use a fresh pipe for each command. The first query follows at most 64 observed ancestors of a creation or exec. The second uses any retained lifecycle event to find the same entity's creation and exec samples in that session, including later observations. A different parent means two sampled edges differed. The transition time, reason and intervening parents remain unknown. Missing parent identity or tied timestamps interrupt comparison. Never infer parent identity from a PID alone.

### 2026-12-22 • Service follow-up

The live sender uses HeadEvent and AckExact. Retirement compares authenticated local bytes to the sent line while holding the store lock. The optional timeline query correlates exact entity keys across sessions while preserving gaps. See [storage recovery](linux-service-followup.md#offline-recovery).

### Resuming an interrupted offline recovery

Add `-resume-recovery` before `recover` to retry into the same private destination. The source and destination stay locked throughout. Every existing destination record must authenticate and match an eligible source record by ID, original timestamp and exact event bytes. The destination stays unchanged if this check fails. The receipt reports verified existing records as `already_copied` and new writes as `copied`. An accepted resume can discard one incomplete destination staging file. Regular recovery still requires an empty destination.
