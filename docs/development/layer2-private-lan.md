# Layer 2 private network build

The main server runs the receiver. The VM runs the signed durable collector. The collector queues records locally and retires them only after the receiver confirms the exact event bytes. A temporary VM-to-server run verified manual spool replay with synthetic events. The unattended signed service requires its own live acceptance run.

## Main server

1. Use an unprivileged account and a dedicated private Linux filesystem directory. Build with `make build-receiver`.
2. Provision a persistent 32-byte random receiver storage key in a caller-owned mode-0600 file. Back it up separately from the event store. Prepare new empty directories when enabling encryption. Plaintext lab stores are incompatible with encrypted stores. Receiver startup checks stored event integrity and identity before accepting requests.
3. Provision a server TLS certificate whose IP SAN matches the server's private IPv4 address. Keep its key private. Configure the trusted client CA. The receiver also checks the enrolled leaf fingerprint and the approved source address.
4. For a single endpoint, run the example below after replacing the example addresses and paths. A firewall policy limiting the listener to the VM is a separate deployment step.

```sh
build/helios-labreceiver -listen 192.168.0.10:8443 \
  -allow-client-ip 192.168.0.176 \
  -state /path/to/new-private-state -storage-key /path/to/receiver.key \
  -endpoint-id ENDPOINT_UUID -client-sha256 CLIENT_CERT_FINGERPRINT \
  -cert server.pem -key server.key -client-ca client-ca.pem
```

For multiple endpoints, replace `-allow-client-ip`, `-endpoint-id` and `-client-sha256` with `-registry registry.json`. This caller-owned mode-0600 file contains up to 16 bindings. Each binding has `tenant_id` and `endpoint_id` UUIDv4 values, a private IPv4 `source_ip` for LAN deployments, and a `client_sha256` array of one or two leaf fingerprints. Prepare each private mode-0700 directory under `STATE/TENANT_UUID/ENDPOINT_UUID`. A verified certificate selects its storage partition. One fingerprint cannot be assigned to multiple bindings.

Use the existing offline `helios-labspool issue-identity` workflow for approved client certificates. For a planned client certificate rotation, add the new fingerprint alongside the current one, restart the receiver with the updated registry, switch the VM credential and remove the old fingerprint in a second controlled restart. To revoke admission, remove the affected fingerprint or binding and restart. The registry is a trusted local operator file, with no automatic distribution or rollback protection.

## Ubuntu VM

Use the signed durable service path with these additional launcher arguments.

```sh
-deliver-to https://192.168.0.10:8443/events
-private-receiver-sha256 SERVER_CERT_FINGERPRINT
```

The signed service policy must include the exact launcher argument vector and enable collector sealing. Supply `delivery-ca.pem`, `delivery-cert.pem` and `delivery-key.pem` through the service manager credential directory, alongside the spool key. The opt-in service override must permit `AF_INET` in addition to `AF_UNIX`. The bundled default unit remains local. The client verifies both the server certificate chain and private IP, then checks the server leaf fingerprint. The private profile uses static trust and rejects managed loopback trust options.

## Restore verification

Stop the receiver before taking a filesystem snapshot or copying its encrypted state. Preserve directory permissions and keep the registry and storage key under separate controlled custody. Restore to a separate private directory and run the receiver using the same endpoint or registry arguments and storage key with `-verify-store`. For a LAN registry, also specify the LAN listen address so the same source-IP policy is parsed. Verification does not bind that address or start a service. It authenticates and validates every record under an exclusive directory lock, refuses unpublished staging data, and prints aggregate store and record counts. Compare the counts with the backup manifest before considering activation.

## Native lab evidence · 26 December 2026

`make verify build-lab build-receiver` passed, including Go tests and vet. The [guest replay fixture](../../tests/integration/layer2_guest_replay.sh) transferred a checksummed spool binary and synthetic fixtures over SSH to a temporary Ubuntu VM directory. The main server used an ephemeral private IPv4 listener, an encrypted disposable store and a two-tenant certificate registry.

- A send attempt while the receiver was stopped failed and the VM spool retained the exact queued record.
- A wrong server leaf pin and an event for the other tenant's endpoint were rejected. Both attempts retained their local queue entries.
- Authorized replay retired the VM event after acknowledgment. Receiver restart and exact replay retained one ciphertext file with the same digest.
- After receiver shutdown, a copied store reported two partitions and one authenticated record with the original key. A different key failed verification.
- The fixture shut down its receiver and removed its temporary VM and main-server directories. The run used manual spool replay and exercised neither privileged sensor collection nor persistent service setup.

## Remaining work

The listener admits at most 32 simultaneous connections before TLS. The receiver has a fixed quota of 4,096 records per endpoint and a 4,096-byte event limit. Retention and tombstones must be designed together to handle events replayed after deletion. Do not use ad hoc deletion to free live capacity. Operator enrollment and planned certificate replacement are available for the lab. Automated enrollment, renewal and revocation distribution, protected registry updates, independent central health, storage backup and restore procedures, and production capacity and availability controls still need implementation. Unattended signed LAN delivery, in-flight crash recovery, sustained workloads and the remaining enterprise controls require further acceptance work.
