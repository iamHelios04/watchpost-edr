# Watchpost console operations

Use the [private console setup](layer8-console.md) first. The examples assume an authorized loopback laboratory, the same UUIDs, private directories and a restrictive `umask 077`. Use separate credentials for browser users, relays and archives. Keep issuer, archive and policy keys under separate administration. The test fixtures generate disposable identities. No external service is contacted by the tests.

## Operator access and renewal

Enroll human users locally. For temporary support, enroll with `--role support`. An administrator opens **Operators**, enters a ticket reference without any secrets and grants 30 minutes. The support user can then sign in to view endpoint names, IDs, last receipt times and collector counters. Every inventory read is audited. The server denies evidence, audit, exports and policy access. **End access** requires a reason and invalidates the session. The API permits 15, 30 or 60 minutes and zero for revocation.

Optional OpenID Connect requires the distribution packages `python3-jwt` and `python3-cryptography`. Register a public authorization-code client with S256 PKCE and the exact redirect URI `https://127.0.0.1:9443/oidc/callback` for the default port. Require MFA and session controls at the provider. Restrict the client certificate to the console origin. Configure one provider in an operator-controlled JSON file with these keys.

| Key | Setting |
| --- | --- |
| `issuer` | Exact HTTPS issuer, including any trailing slash |
| `client_id` | Registered public client identifier |
| `authorization_endpoint` and `token_endpoint` | Explicit HTTPS URLs without credentials, query or fragment |
| `public_key` | Pinned RS256 verification key as a PEM string, at least 2048 bits |
| `ca` | Optional path to the provider TLS issuer bundle. Defaults to system roots |

Verify provider configuration and the immutable subject out of band. Binding clears the local passphrase verifier. An absent or mismatched provider locks out bound users. Keep a separately protected recovery administrator. Change the issuer verification key through a reviewed configuration update and restart both processes. There is no discovery, automatic key rollover, account creation from claims or synchronization of provider logout.

```sh
python3 -B -m console.server --state "$STATE" bind-sso --cert "$OPERATOR_CERT" \
  --tenant "$TENANT" --issuer "$ISSUER" --subject "$SUBJECT"
python3 -B -m console.server --state "$STATE" serve --cert "$SERVER_CERT" \
  --key "$SERVER_KEY" --ca "$CLIENT_CA" --oidc "$OIDC_CONFIG"
```

SSO binds the one-time state, nonce and verifier to the enrolled client certificate for three minutes. The console verifies signature, issuer, subject, audience, authorized party, issue time, expiry and nonce. A session expires at the earlier of token expiry or 30 minutes. Console logout ends only that console session. See [OIDC token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) and [OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html).

For planned certificate rotation, check the new leaf, issuing CA and possession of the new key before changing the binding. Use a fresh certificate for the same principal. This local action keeps the account, authentication method, role and scope, drops temporary support and prevents reuse of the old certificate on this installation. It requires an active old identity. Use permanent revocation and a separate incident process for compromise. Reconcile older backups separately.

```sh
python3 -B -m console.server --state "$STATE" rotate --tenant "$TENANT" \
  --cert "$OLD_PUBLIC_CERT" --replacement "$NEW_PUBLIC_CERT"
```

## Signed trust delivery

1. Prepare the [Layer 7 signed bundle](layer7-live.md#signed-trust-updates) and binary `.sig` file offline. Generate the digest with `sha256sum "$BUNDLE"`. Verify the tenant, endpoint, authorities, revision, time window and file digest independently.
2. In **Policies** submit a descriptive title. Put exactly `WP-BUNDLE-1 <endpoint UUID> <lowercase SHA-256>` in the scope, substituting both values without brackets. A different administrator must approve the matching digest. Maintain distinct human accounts.
3. Publish from the console host. Only a verified, current bundle for an enabled relay is eligible. A higher revision replaces the previous release. An identical retry is safe.
4. On the authorized relay, provision the root public key and a positive minimum revision independently. Create a private mode-0700 stage directory. Omit `--interval` for one fetch or specify 30 to 86,400 seconds. This example requires a local or privately forwarded console connection.

```sh
python3 -B -m console.distribution --tenant "$TENANT" --endpoint "$ENDPOINT" \
  --root "$ADMIN_PEM" publish --state "$STATE" "$BUNDLE"
python3 -B -m console.distribution --tenant "$TENANT" --endpoint "$ENDPOINT" \
  --root "$ADMIN_PEM" pull --stage "$STAGE" --minimum "$FLOOR" \
  --host 127.0.0.1 --port 9443 --cert "$RELAY_CERT" --key "$RELAY_KEY" \
  --ca "$SERVER_CA" --interval 60
```

The relay requests `/v1/task-trust`, verifies the signature and scope again, syncs both files and atomically switches `current`. It reports the revision and exact digest. **Staged** means the relay reported storage. It cannot prove use or enforcement. Use `$STAGE/current/bundle` with the Layer 7 receiver's `-task-trust` plus `-task-root` and `-task-min-revision`. Protect the revision floor across restores. A trust change during live review interrupts the stream. Restart under the updated policy and record the coverage gap. Monitor expiry and the 256-directory limit. Archive superseded versions under approved retention before reaching capacity. The console cannot run arbitrary commands or update binaries.

## Independent audit collection and optional forwarding

Run collection as a separate unprivileged archive owner. Enroll its dedicated certificate with `--role archive`. Only tenant-scoped `GET /v1/audit?after=N` is permitted. Provide a private mode-0700 directory and a separate random 32-byte binary HMAC key in a private regular file. The archive and its checkpoints need independent storage and access control. Treat even metadata as sensitive.

```sh
python3 -B -m console.archive --tenant "$TENANT" --directory "$ARCHIVE" \
  --mac-key "$MAC_FILE" collect --host 127.0.0.1 --port 9443 --ca "$SERVER_CA" \
  --cert "$ARCHIVE_CERT" --key "$ARCHIVE_KEY"
python3 -B -m console.archive --tenant "$TENANT" --directory "$ARCHIVE" \
  --mac-key "$MAC_FILE" --anchor "$CHECKPOINT" verify
```

After initial collection, retain the returned JSON pair of sequence and tag under independent, write-protected custody. Pass the last trusted checkpoint with `--anchor "$CHECKPOINT"` before every subsequent subcommand. Advance it only after a successful verified collection. Each call fetches up to 128 rows including the previous record on retries. Repeat until unchanged. Divergence after a source restore requires investigation. Preserve the archive and compare histories before starting a new chain. The chain authenticates recorded bytes. It cannot recover activity omitted at the source or detect tail deletion without an independent checkpoint. The SQLite archive has a 131,072-page cap. Monitor space and plan archival rotation.

The optional HEC client sends audit fields and selected alert metadata, including title, priority, evidence digest and record identifiers. It excludes raw evidence. Use only an authorized destination with a verified TLS CA and an acknowledgment-enabled token in an owner-only regular file. This command is for an approved integration environment. The lab uses a local HTTPS simulator.

```sh
python3 -B -m console.archive --tenant "$TENANT" --directory "$ARCHIVE" \
  --mac-key "$MAC_FILE" --anchor "$CHECKPOINT" hec --host "$HEC_HOST" \
  --port 8088 --ca "$HEC_CA" --token "$HEC_TOKEN_FILE"
```

The command prints the number confirmed, processes up to 64 rows in order and stops on a pending receipt. Schedule repeat invocations with monitoring for a stalled cursor. It saves a pending channel and ID across restarts and retries unconfirmed submissions after ten minutes. Lost replies or interrupted commits can produce duplicates. Deduplicate on `watchpost_event_id` and use a separate archive for each destination. See [HEC indexer acknowledgments](https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/about-http-event-collector-indexer-acknowledgment). A live Splunk deployment and OpenHomeSIEM remain unverified. OpenHomeSIEM requires its own confirmed schema, authentication, replay and receipt contract.

## Retention and recovery

The local state owner can place a hold on a single record with an approved reason. A separate authorized action releases it. Retirement requires explicit approval under the applicable retention policy. No scheduler deletes evidence.

```sh
python3 -B -m console.server --state "$STATE" disposition --tenant "$TENANT" \
  --event "$RECORD_ID" --reason "$TICKET" hold
python3 -B -m console.server --state "$STATE" backup --tenant "$TENANT" "$EMPTY_DIR/console.db"
```

For an approved release use `release` in place of `hold`. For approved retirement supply `--before "$UNIX_CUTOFF" retire`. The record must be older than the past cutoff, unheld and resolved or observed. The transaction retains a scoped digest for retry handling and writes audit history. This removes the live record logically. It cannot erase old pages, backups, exported metadata or other copies.

A tenant backup builds a new database containing inventory, health, records, holds, retired digests, policies and scoped audit. It excludes login material, grants and active deliveries. Approved and pending proposals become archived. Reconcile later holds, retirements, certificate status, trust floors and audit checkpoints before use. Restore in a fresh private directory, re-enroll approved identities, verify tenant and evidence digests and require new approvals before publication. The installation-wide backup includes authentication and distribution state.

For process recovery, start the normal console first. Start the same command with `serve --standby` and identical options on the same machine, using the same private local filesystem. A file lock selects one listener. After the active process exits the standby acquires the lock and serves the same database. Reauthenticate users and start a replacement standby. During maintenance stop the standby first. A hung leader, disk failure or loss of the host requires an independent recovery procedure. Never share this lock over network storage.

## Verification boundary

Run `make test-console-services`. The disposable providers exercise the protocol and the real Go receiver, SQLite and browser clients operate locally. The [measurement record](../../PERFORMANCE.md#layer-8-console-recovery) describes the workload. External provider interoperability, third-party assurance, sustained mixed-fleet load, multi-host failover, automatic agent rollout and managed encryption keys remain separate release gates.
