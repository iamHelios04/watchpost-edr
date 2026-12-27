# Private Linux fleet operations

The management service coordinates **pre-positioned** Linux lab releases. It has no remote shell, system package manager, file upload or service restart API. A local release worker invokes the existing [signed lab installer](../adr/0008-lab-release-trust.md) under a dedicated unprivileged account. It only changes the selected private installation directory. Use disposable roots for validation. Do not target a running service or a customer device.

## Release workflow

1. Build and review the binary digests and the signed release catalogue. Keep the catalogue root, release signer and rollback signer separate. Verify that the catalogue permits the new and recovery releases for the entire maintenance window. The installer persists newer catalogue restrictions even if an installation fails.
2. Prepare one UTF-8 JSON plan for one tenant. Protect the reviewed bytes, the pinned installer binary, catalogue, keys, local scope and artifact directory against writes by the endpoint worker. Distribute the plan and signed artifacts through an approved private provisioning process. Use identical plan bytes at the controller and targets. All recipients of the local plan can read its target UUIDs.
3. Use `inspect` and independently compare the plan and all digests. Propose the exact returned scope string in **Policies**. A different active administrator must approve it. The local operator schedules that exact file. The scope binds the complete ordered plan, including whitespace. The controller checks enrollment and approval at scheduling time. Pause or cancel outstanding work explicitly when an approver leaves.
4. Poll from each authorized endpoint. The mTLS relay obtains only its own assignment digest. The worker refuses a mismatched identity or plan. The Go installer validates the signed catalogue, revision floor, manifest, platform and both artifacts. An identical retry after an interrupted response verifies the active release again.
5. Open **Rollouts** as administrator. Check the canary first. A failed verification, clock regression, health loss on the verification sample or wave timeout pauses pickup. Each verified target must supply a recent, zero-failure running sample after verification with a different session from the last known one. Operate the separately authorized service lifecycle outside this workflow. An accepted sample cannot prove which executable is running. Without prior health there is no earlier session for comparison.
6. Review the latest state before every action. Pause, resume and cancel require a reason and the current plan, wave and revision. Refresh after a conflict. Resume requires new samples from previously verified targets in the current wave. Cancellation prevents future pickup. Previously issued work can finish. For recovery, submit a new, higher-sequence plan with an independently signed rollback ticket. Cancellation alone does not restore earlier files.

| Plan field | Required value |
| --- | --- |
| `version` | `WP-FLEET-1` |
| `tenant`, `targets` | One canonical tenant UUIDv4 and an ordered array of 1–512 unique enrolled endpoint UUIDv4 values |
| `release`, `sequence` | Target release ID and strictly increasing positive operation sequence. For rollback use the ticket sequence and the previously installed target |
| `operation` | `install` for initial installation or upgrade, `rollback` for recovery |
| `manifest`, `catalogue` | Lowercase SHA-256 of the exact signed target `release.json` and catalogue files |
| `ticket` | JSON null on install, lowercase SHA-256 of the signed rollback document otherwise |
| `expires` | Unix seconds, in the future and at most 24 hours ahead |
| `batch` | 1–64 targets per wave after a single canary |
| `timeout` | 60–3600 seconds per wave |

One current campaign per tenant is retained alongside the audit trail. Plan size is limited to 32 KiB. The [integration fixture](../../tests/integration/layer8_fleet.py) constructs the complete input from disposable signers. Timeouts and expiry are evaluated during reads, pickup, health or admin operations. Poll at a shorter interval than the wave timeout. Keep clocks synchronized. Preserve plans externally when retaining history.

```sh
python3 -B -m console.fleet --plan "$PLAN" inspect
# After the independent review and approval
python3 -B -m console.fleet --plan "$PLAN" schedule --state "$STATE"
# On a separately provisioned, unprivileged lab worker
python3 -B -m console.fleet --plan "$PLAN" poll \
  --tenant "$TENANT" --endpoint "$ENDPOINT" --installer "$INSTALLER" \
  --root "$PRIVATE_INSTALL_ROOT" --public-key "$CATALOGUE_ROOT" \
  --catalogue "$CATALOGUE" --floor "$FLOOR" --bundle "$BUNDLE_DIR" \
  --ca "$SERVER_CA" --cert "$RELAY_CERT" --key "$RELAY_KEY"
```

For rollback replace `--bundle "$BUNDLE_DIR"` with `--ticket "$ROLLBACK_TICKET"`. A catalogue root is a raw 32-byte Ed25519 public key. Preserve the installation high-water state and provision the minimum catalogue revision independently. A new plan must also increase the tenant sequence. The local installer rejects an old local sequence even after a controller restore. The private installer supports eight release directories. Plan operator-reviewed capacity management and interruption recovery before exceeding that limit.

## Endpoint retirement

Only after obtaining the required decommissioning approval, the state owner can use `python3 -B -m console.server --state "$STATE" decommission --tenant "$TENANT" --endpoint "$ENDPOINT" --reason "$TICKET"`. This permanently closes relay enrollment for the scoped UUID, revokes its existing console relay access, withdraws pending trust distribution and cancels an unfinished campaign containing that endpoint. Retained inventory, holds, health and event history remain subject to retention. A replacement needs a fresh endpoint ID. Separately revoke credentials at other layers and handle offline devices, active work, pending evidence and older backups. No device is remotely wiped.

## Service templates and validation

The [systemd templates](../../packaging/console) use loopback only. They assume a protected `/opt/watchpost` module tree, root-provisioned files under `/etc/watchpost`, service-specific private state and [systemd credentials](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#LoadCredential=). The explicit paths in the units are the provisioning contract. No unit is installed by the build.

- `watchpost-console@.service` uses the dedicated `watchpost-console` account and the same local lock for both instances. One acquires the listener, the other waits. After failure the replacement worker returns as standby. Both require the same enrolled database, TLS and issuer configuration. Stop both for coordinated maintenance.
- `watchpost-rollout.timer` invokes the dedicated `watchpost-rollout` account. Its local scope file supplies `TENANT`, `ENDPOINT` and `FLOOR`. Remove the plan from scheduling after the campaign. No startup of edited agent code is implied.
- `watchpost-archive@.timer` takes an enrolled tenant UUID as instance. Its dynamic user has separate audit state. Provision a trusted initial checkpoint using the [archive procedure](layer8-operations.md#independent-audit-collection-and-optional-forwarding). Monitor each run and independently retain later checkpoints. The template assumes a local HTTPS HEC destination. Keep its test credentials separate. Collection and forwarding are bounded per invocation, so monitor sustained input rate against drain rate.

```sh
systemd-analyze verify packaging/console/*
make verify test-console-operations
python3 -B tests/integration/layer8_fleet.py --browser
python3 -B tests/integration/layer8_load.py --seconds 120
```

The browser exercise requires the separate Chromium fixture. The systemd check validates definitions only. The signed upgrade fixture uses two builds of this checkout with different linker options, two disposable roots, simulated health and actual signature and file verification. It never executes installed artifacts. Release acceptance still needs native lifecycle validation with real version attribution, independently managed signing, provisioned hosts, controlled service restart, representative load, host failure and an independent security review.
