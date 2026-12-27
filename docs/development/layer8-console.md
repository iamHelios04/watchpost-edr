# Layer 8 private security console

An optional [live Linux activity feed](linux-live-view.md) adds detailed process, file and network observations to a separate authenticated view. The standard console does not start a sensor.

The console is a separate Python 3.12 process with a local SQLite database. It reuses the Linux receiver's case exports and the Layer 7 mutual TLS relay contract. It leaves the Go endpoint and receiver on their existing privilege and storage boundaries. Browser assets are local. The lab binds only to 127.0.0.1 and uses TLS 1.3. Run under a dedicated unprivileged account with a private, encrypted volume.

See [console operations](layer8-operations.md) for identity federation, certificate rotation, temporary support, scoped release delivery, audit forwarding, retention and recovery.

## Start a private instance

Provision a server certificate with an IP subject alternative name for 127.0.0.1 and a trusted issuer. Provision unique client certificates for each operator and endpoint relay. Give the server only its own private key, the trusted client CA and the public enrollment certificates. Install the analyst client identity in the analyst browser and trust the server issuer. Keep the client key on the analyst device. Use the same canonical tenant and endpoint UUIDv4 values as the existing Watchpost registry.

From the repository root, set the variables below to the appropriate local paths and UUIDs. Use a fresh state directory and enroll each identity once. Enrollment prompts privately for an operator passphrase of at least 14 characters. The server keeps a salted scrypt verifier. The relay uses its client certificate alone.

```sh
umask 077
STATE="$HOME/watchpost-console"
mkdir -m 700 "$STATE"
python3 -B -m console.server --state "$STATE" enroll --tenant "$TENANT" \
  --name operator --role admin --cert "$OPERATOR_CERT"
python3 -B -m console.server --state "$STATE" enroll --tenant "$TENANT" \
  --name linux-lab-01 --role relay --endpoint "$ENDPOINT" --cert "$RELAY_CERT"
python3 -B -m console.server --state "$STATE" serve --cert "$SERVER_CERT" \
  --key "$SERVER_KEY" --ca "$CLIENT_CA"
```

Visit https://127.0.0.1:9443/ with the enrolled browser. On a separate authorized workstation an existing SSH tunnel can forward local port 9443 to 127.0.0.1 port 9443 on the lab server. Use the exact loopback origin with the configured port. Stop the foreground process with Ctrl+C. The database persists. Sessions expire after 30 minutes or a restart. A new sign-in supersedes the prior session for that certificate.

## Workflows

- **Overview and alerts.** Active alerts include open and investigating records. High-priority active alerts are a subset. Select 6h, 12h or 24h for the activity chart. Each window includes the current partial UTC hour and the preceding whole hours. The default is 24h. The solid line shows all stored console records received in that window. The dashed line shows flagged records. Flagged records are part of the total, including resolved alerts. Expand the chart for exact hourly counts. Search filters the record list. The cards and chart summarize the tenant. Changing an alert status claims or resolves the record under the current operator. Reopening releases the owner. Concurrent edits must use the latest revision.
- **Cases.** Generate a JSON case with the [Layer 6 workflow](layer6-investigation.md). Import an approved file with the command below. Inspect the evidence timeline, process ancestry and original JSON. Each case retains its SHA-256 and the source event hashes. The importing operator must authenticate the case against the independent export receipt. Matching internal hashes cannot establish who supplied a file. Case changes require a distinct finding ID. Current import is manual.
- **AI governance.** Set the [Layer 7 journal drain](layer7-live.md#storage-and-delivery) host to 127.0.0.1 and port to 9443 with the enrolled relay certificate, key and trusted server issuer. Each accepted scoped delivery receives an exact-byte digest after commit. Mismatched retry contents are rejected. Scope violations are high review priority. Descendant comparisons outside root scope, unresolved permission requests and full-access sandbox observations receive medium priority. These are triage choices, independent of detection confidence.
- **Endpoints.** One endpoint row shows the latest governance delivery and the latest running sensor sample separately. Send a copy of the existing collector health NDJSON to the health client below. It forwards timed running samples only. Avoid putting a network operation on the collector's critical output path. Collector health shows recent samples, recent samples with failures, stale samples, missing samples, clocks ahead of the console and retired endpoints. A sample older than 90 seconds is stale. Missing counters stay blank. The failure count sums reservation failures, discarded records, invalid records, processing failures, write failures and abandoned entries from that sample. A recent sample provides no guarantee of continuous capture or current availability.
- **Policies.** Analysts and administrators can submit review proposals. An administrator other than the author can approve or reject. For a signed Layer 7 trust bundle, approval of the exact endpoint and digest permits a separate publication step. The latest release shows pickup or expiry status. There is no remote execution path.
- **Rollouts.** Administrators can inspect canary and wave status, pause pickup, resume after investigation or cancel a [pre-approved Linux campaign](layer8-fleet.md). Open the latest view with Refresh. The inventory also marks decommissioned endpoints.
- **Access.** Viewers see metadata, inventory and policies. Analysts can also inspect evidence, change alert status and propose policies. Administrators additionally review others' policies, change viewer and analyst access, inspect audit history and export record metadata. Relay identities are isolated to one endpoint. Local enrollment is required for new administrators. Disabling access invalidates the operator session. Permanent local certificate revocation prevents browser reactivation.
- **Audit and exports.** Sign-ins, relay intake, evidence access, policy and status changes, access management and metadata exports are recorded. The JSON export is scoped to the current organization and excludes raw evidence. Protect downloads as private data. The local database owner can change audit history. Use the separate archive collector and retain authenticated checkpoints independently. The OpenHomeSIEM interface remains unverified.

```sh
python3 -B -m console.server --state "$STATE" import-case --tenant "$TENANT" \
  --endpoint "$ENDPOINT" case.json
python3 -B -m tools.console_health --tenant "$TENANT" --endpoint "$ENDPOINT" \
  --host 127.0.0.1 --ca "$SERVER_CA" --cert "$RELAY_CERT" --private-key "$RELAY_KEY" < health.ndjson
python3 -B -m console.server --state "$STATE" revoke --tenant "$TENANT" --cert "$RETIRED_CERT"
```

## Storage and recovery

The private SQLite database contains plaintext operational data and authentication verifiers. Keep backups on encrypted, access-controlled storage. The default database limit is 131,072 pages. Each tenant has a 20,000-record ceiling and up to 256 policy proposals. Relay enrollment is limited to 512 endpoint rows per tenant. The process limits connections to 16, concurrent passphrase checks to two and concurrent admitted relay requests to four per tenant. Clients must retain unacknowledged records on HTTP 429 and retry later. Audit growth shares the database cap. Monitor capacity before reaching it. A failed commit leaves delivery unacknowledged. Manual holds and retirement are available. Automated retention, quota fairness, multi-host deployment and sustained fleet acceptance remain pending.

```sh
python3 -B -m console.server --state "$STATE" backup "$PRIVATE_BACKUP/console.db"
```

Use a new backup filename. The backup contains every tenant in this installation. Restore into a new empty private mode-0700 directory with a mode-0600 copy named console.db. Reconcile certificate revocations and role changes after the backup timestamp before starting service from that directory. Never expose a multi-tenant backup to a customer. Use the scoped backup procedure in the operations guide for isolated tenant recovery.

## Verification

Run `make test-console-operations` for ephemeral TLS certificates, genuine Layer 6 case generation, scoped relay intake, duplicate and conflict tests, stale health rejection, role enforcement, policy separation, backup reopen and relay recovery. The test uses synthetic activity. Supply `--heartbeat` with one approved sampled health JSON object to exercise a native sample. The optional browser exercise requires Playwright and Chromium, installed separately.

```sh
python3 -B tests/integration/layer8_console.py --browser --screenshot build/console.png
python3 -B tests/integration/layer8_services.py --browser
python3 -B tests/integration/layer8_fleet.py --browser
```

The browser fixture uses a disposable self-signed test server and client certificates. Its browser context accepts the ephemeral server certificate. The relay and API fixtures verify the server against the test issuer. Production browser trust, certificate distribution and remote network deployment require independent validation. The lab server uses Python's standard HTTP handler and is restricted to loopback. Release review must cover the serving stack, external identity, encryption and key management, abuse resistance, independent security testing, high availability and recovery under load.
