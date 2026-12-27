# Layer 2 start · Local ingestion lab

The owner authorized starting Layer 2 alongside the open Linux Layer 1 acceptance work. This increment exercises the ingestion contract with synthetic events on loopback. It runs under the regular development user and uses the existing event schema and receipt format.

## Build and run

Build the receiver with the pinned project toolchain.

```sh
make build-receiver
```

Run it with an existing, durably provisioned, dedicated mode-0700 directory on a Linux filesystem that supports file and directory synchronization, directory locks and rename without replacement. Use a separate directory for each test endpoint. Supply a lab server certificate valid for the loopback IP, its key, the client trust roots, the authorized client leaf's SHA-256 fingerprint over DER encoded as 64 hex digits, and the endpoint UUIDv4. Use test identities and protect the private keys.

```sh
build/helios-labreceiver -listen 127.0.0.1:8443 \
  -state /path/to/private/receiver-state -endpoint-id UUID \
  -cert server.pem -key server.key -client-ca client-ca.pem \
  -client-sha256 CLIENT_CERT_FINGERPRINT
```

The inputs above are placeholders. Supply an authorized synthetic event as a single LF-terminated JSON line in a POST to `/events` with content type `application/x-ndjson`. TLS 1.3 verifies the client chain, and the receiver additionally checks the exact leaf certificate pin. The endpoint UUID in the event must match the UUID configured for that certificate.

## Receipt and limits

- The receiver writes and synchronizes a private staging file, publishes it without replacing an existing file, and synchronizes the directory before returning HTTP 200 with the event ID and SHA-256 digest of the original bytes.
- Repeating identical bytes under the same endpoint and event ID returns the same receipt. Reusing an ID with different bytes returns 409. A client that gets no receipt can send the original bytes again.
- The receiver holds one exclusive directory lock and admits one ingestion request at a time. It caps new records at 4,096 and each record at 4,096 bytes. Physical disk consumption includes filesystem metadata. Busy or full stores return a retryable 429, and storage failures return a retryable 503. Reopening removes an unpublished staging file and retains published events.
- The original loopback example saves plaintext synthetic events in owner-only files. The [private LAN build](layer2-private-lan.md) requires encrypted state and adds operator-managed certificate bindings. There is no retention job, live deletion, automatic certificate renewal, fleet enrollment, multi-tenant storage or availability claim. Certificate replacement is an offline operator action for this lab. Keep the state on a trusted local filesystem and never commit it or certificates and keys to Git.

## Next acceptance gate

Verify controlled receiver interruption and retry with the actual agent spool over loopback. Then design and approve the private LAN profile for the VM and main server, including an explicit peer identity, network restrictions, encrypted retention and bounded recovery. Measured capacity, crash and power-loss recovery and independent health monitoring remain acceptance work. The Linux Layer 1 acceptance score is tracked independently in the [Linux audit](linux-layer1-completion-audit.md).
