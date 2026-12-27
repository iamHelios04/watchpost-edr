# Layer 6 manual investigation

Open one Layer 3 or Layer 4 finding on the analysis host to inspect what happened and how Watchpost knows. The workflow uses an encrypted receiver snapshot. It reproduces the finding, collects its cited records and shows the surrounding activity of the identified processes. The resulting HTML opens locally and has expandable original events. No AI provider, web service or VM connection is required.

## Open a finding

Use a stopped or consistently restored registry store. The analysis account needs access to its encrypted state and corresponding storage key. Start with the finding ID, tenant and endpoint from the [Layer 3 report](layer3-detection.md) or [Layer 4 comparison](layer4-behavior.md). Use an access-controlled analyst workstation. A case export contains plaintext telemetry.

```sh
make build-receiver
umask 077
mkdir -m 700 -p "$HOME/watchpost-audit"
set -C
build/helios-labreceiver -detect-tenant "$TENANT_UUID" -endpoint-id "$ENDPOINT_UUID" \
  -state "$SNAPSHOT_ROOT" -storage-key "$RECEIVER_KEY_FILE" \
  -open-finding "$FINDING_ID" -investigation-audit "$HOME/watchpost-audit" > case.html
```

Open the resulting file in a local browser after a successful exit. The shell's no-clobber setting protects existing output. Use a new filename on each export. For a machine-readable case add `-case-format json` and redirect to a new JSON file.

For a behavioral finding, use `-behavior-tenant` in place of `-detect-tenant`, and add `-baseline-state "$REFERENCE_ROOT" -baseline-sha256 "$APPROVED_DIGEST"`. Use this mode also for a Layer 3 rule found in the Layer 4 holdout. The engine reproduces the selected comparison before resolving the finding. Merely supplying report JSON cannot add events to an investigation.

## Read the case

- **Start with the trigger.** The heading describes the rule or model. The report identifies its version, session, tenant, endpoint and snapshot digest. A behavioral case also records the approved baseline and numerical threshold.
- **Read the timeline by capture time.** Each row includes the PID, outcome, capture time, agent receipt time and inclusion reason. All finding evidence is retained. Additional context requires the same endpoint, session, PID and lifetime identity as a directly cited event and a capture time within 60 seconds of the trigger. At most 200 additional rows are included in chronological order. Omitted eligible rows are counted. Event ID breaks timestamp ties only for display.
- **Follow process ancestry.** Each link jumps to the event supporting that observation. For an activity trigger, the engine first finds its most recent eligible process observation. At each step it checks parent identity, PID, capture order and observed exit. An earlier observed parent relationship describes the time it was captured. Reparenting, missing observations, ambiguous timestamps, inconsistent identities, a cycle or the 64-observation bound can limit the chain.
- **Inspect the original.** Expanding a row shows the source JSON and its SHA-256. In JSON exports, decoding the `original_json_line` string recovers the exact bytes, including the newline and unknown additive fields. The checksum applies to those bytes. The HTML uses escaped text and in-document links, with scripting and external resources disabled.
- **Check coverage.** A snapshot of events alone cannot attest continuous sensor operation. Every case says continuity is unknown. Missing process identities are counted among direct evidence. Empty stretches in the timeline supply no proof of either loss or inactivity. Specific loss intervals would require authenticated health evidence.

## Access audit and limits

The command executes under the local Unix account and pins its scope to one tenant and endpoint. A separate caller-owned mode-0700 audit directory holds up to 4,096 private per-request JSON Lines receipts. The operator must manage access, archiving and retention. Never reuse an evidence or credential directory for audit or reports.

A valid request durably records its start before reading evidence and its export authorization before writing plaintext. A completed export records its format, effective UID, scope, finding identifier, snapshot digest, optional baseline digest and SHA-256 of the emitted report. The receipt excludes raw events. A failure after opening the receipt is recorded when storage permits. An incomplete receipt indicates an interrupted or uncertain operation. A successful export confirms that output was written. Viewer identity, later file access and downstream copying are outside this local audit.

Both snapshot readers enforce the 4,096-record partition limit and exclusive lock. A 30-second analysis deadline is checked between phases and during report writes. Filesystem calls depend on host I/O responsiveness. There is no arbitrary command, remote response action or endpoint modification path. The owner of the audit files can alter them. Centrally enforced analyst roles, independent audit retention and validated chain-of-custody procedures are separate enterprise controls.

## Reproduce the walkthrough

```sh
make verify build-receiver
python3 -B tests/integration/layer6_case.py --example build/investigation-example.html
```

The optional example path must be new. The fixture uses synthetic events and temporary certificates. It sends records out of order to the loopback receiver, opens both kinds of findings and checks the trigger, file context, observed parent, raw bytes, timeline links and audit outcomes. It also verifies rejection for the wrong tenant, an unknown finding and an audit directory inside the source partition. The source ciphertext is compared before and after. The example remains available locally after the temporary receiver, keys and snapshots are removed.
