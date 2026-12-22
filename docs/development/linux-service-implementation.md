# Linux service implementation • 2026-12-22

Development build only. The default durable unit still collects locally. No installation, guest access, verifier run, test or measurement accompanied these changes.

## Scoped observation

The Linux amd64 loader checks the object digest, selected function prototypes and scope before attaching. Each group requires all its selected hooks. A missing hook is a startup error. The 72-byte record has ABI version 1. Its tags and JSON 0.17 event classifications are defined in schema/events/objects.go. Activation is explicit.

| Agent selector | Durable option with -durable-mixed-cgroup | Data and interpretation |
| --- | --- | --- |
| -mutation-cgroup | -durable-mutations | Eight hooks. Regular file device and inode at rename, unlink, link and attribute change entry. Attribute request mask where applicable. Positive vectored and iterator read/write return counts. |
| -socket-cgroup | -durable-sockets | Twelve hooks. Internet bind, listen, accept, shutdown, stream connect, UDP send/receive results and TCP close entry. Local socket bind and connect results. No names or payloads. |
| -context-cgroup | -durable-context | Five hooks. Prior and target kernel effective UID and supplementary group counts on override, restore and commit entry. Successful mapping length, requested RWX bits and anonymous flag. Current task namespace switch target for mount, IPC, network and UTS. |

Entry observations do not establish completion. A connected port does not identify each UDP destination. Counts at separate hooks can describe the same call. Kernel IDs need namespace context. Namespace observations do not identify a container. No paths, group lists, memory addresses or contents are added. Review targets include Linux 6.8 [VFS](https://github.com/torvalds/linux/blob/v6.8/fs/namei.c), [INET](https://github.com/torvalds/linux/blob/v6.8/net/ipv4/af_inet.c), [credentials](https://github.com/torvalds/linux/blob/v6.8/kernel/cred.c), [mapping](https://github.com/torvalds/linux/blob/v6.8/mm/util.c) and [namespaces](https://github.com/torvalds/linux/blob/v6.8/kernel/nsproxy.c). Distribution kernel BTF and verifier approval remain separate gates.

## Delivery and operational health

The optional -fair-queue mode schedules by PID within a bounded output batch, preserving order within each PID. Use -queue-depth from 2 through 64 or -durable-fair-queue for 64. Cross-process output order can change. This cannot prevent an upstream hot producer from filling the ring. Spool retirement still requires the exact event ID and byte digest acknowledgment. A receiver must commit and deduplicate before acknowledging. A matching response alone cannot prove storage survived a crash.

The supervisor reports observed loss, persistence by type and uncertain writes. Delivery tracks retirement by type and rejects unreconciled terminal totals. The [systemd status message](https://man7.org/linux/man-pages/man3/sd_notify.3.html) carries capture, backlog pressure and delivery state. A busy spool can produce unknown pressure. Degraded status requires inspection even while the watchdog advances. Disabled delivery is expected in local mode.

## Managed loopback profile

The optional [Debian instance override](../../packaging/lab/managed-delivery.conf.example) is a source example only. Do not enable before isolated validation. Use an operator-owned instance drop-in and protect the environment file from service writes. Manual staging uses /usr/local/libexec/helios instead of /usr/lib/helios. This example uses the legacy release public key path. A catalogued installation also requires both catalogue options and an already committed matching catalogue in its read-only release root.

1. Bind the instance to an endpoint UUID. Create separate service-owned 0700 state directories under /var/lib/helios-lab-{identity,revocations,receiver}/UUID. Place the endpoint CA issuer.pem, full current.crl and pinned 32-byte Ed25519 receiver.pub in /etc/helios-lab/identity/UUID. Keep operator and issuer private keys off the endpoint.
2. The operator policy file in that directory supplies HELIOS_MIN_CRL, HELIOS_MIN_RECEIVER_CRL and HELIOS_MIN_RECEIVER_REVISION as positive decimal floors. Set HELIOS_LOOPBACK_URL to an explicit loopback HTTPS address with port and /events path. Set HELIOS_RECEIVER_URI to the expected receiver URI SAN. Use no secrets in policy. The receiver must also pass IP verification.
3. The identity timer invokes helios-labspool maintain-identity every five minutes with jitter. It imports a full signed revocation list before activation, writes request.pem in private identity state when issuance or renewal is needed, and checks for reply.pem in the operator directory. Only transfer the CSR through an authorized channel. An independent issuer must authorize the endpoint and place the signed certificate response. The default renewal lead is 15 minutes. Expired or revoked active identities require operator recovery. No remote enrollment server is included.
4. As the service account, import a signed receiver policy using helios-labspool -directory DIR -receiver-document FILE -receiver-key KEY -receiver-min-revision N -identity-uri spiffe://helios.lab/UUID -tls-peer-uri URI -tls-min-crl NUMBER import-receiver-trust. DIR is the private receiver directory. KEY is receiver.pub. Match all pins with the service policy.
5. ReceiverBundle in internal/transport/receiver_linux.go defines the exact compact Go JSON payload. Sign the domain string HELIOS lab receiver trust v1 followed by one NUL and the payload bytes. The compact JSON envelope has payload then signature, both standard base64. Use Unix seconds, one or two direct CAs with one full signed CRL each, and validity contained in every CA and CRL interval. Authorize old and new CAs together before switching, then publish a higher revision omitting the old key. Advance protected floors independently. A removed and later reintroduced key lacks continuous local CRL history.
6. Delivery rereads identity, client revocations and receiver policy before each attempt. The TLS callback checks validity and client revocations again. A concurrent policy change cannot recall an in-flight transmission. Missing or invalid state can fill bounded storage during an outage. Monitor pressure and loss. The override permits IP socket creation for the service and restricts addresses to loopback. Confirm effective filtering and same-UID file access on the guest.

## Release and storage maintenance

An operator can require -catalogue PATH and -catalogue-min-revision N alongside -public-key. The signed Catalogue in internal/labrelease/catalogue_linux.go binds up to eight releases by ID, sequence, exact release.json byte digest including any final newline, and signer. Rollback uses its own key. A new valid catalogue becomes binding before selecting a release, even if that release is denied. Preserve a known safe recovery entry. Catalogued supervision polls the supplied catalogue and public key every second. Changed or unreadable inputs, backward wall clock steps across seconds and expiry request cancellation. For planned updates stop the supervisor and admit the new policy before restarting. The earlier release or catalogue expiry limits supervision. Foreground signed configuration with -config-state-dir separately polls the authorized revision and digest every second and requests cancellation on invalidation.

For stopped service key changes, preserve both independent 32-byte keys under /etc/helios-lab/{spool,history}-keys/UUID.previous and UUID.key for the chosen store. The corresponding helios-rotate-spool@ or helios-rotate-history@ oneshot takes the store lock, checks endpoint ownership, rewrites encrypted records and reopens records using the replacement key. Keep both keys through interruption and recovery. Do not destroy either key until recovery and the final receipt have been independently verified. There is no automated escrow or key destruction.

## Build record

Regular-user offline make build-lab, one Go build job. SHA-256 of local artifacts, without a release signature or runtime approval.

| Artifact | SHA-256 |
| --- | --- |
| objects_bpfel.o | 92cc5886712f5d37080dd9d7c38d2c6cdd806249351078ed6558cca16b2bf231 |
| helios-agent | 3a6532a7224eb09d717d402d660f1bdeb7d6cf5461f9ee86808f0a23b2f802c1 |
| helios-labspool | 3699805101a680a0a652a1cb9f08656e5163127db74fb988abdba8d2843837cf |
| helios-labrelease | d3f38c49f4cd5b8bf902afae4c0a1554156ce4ab20d5ba191c1fee1e1054d63a |
