# ADR 0007 · Private Linux lab delivery and activation

The current workflow keeps collector output on bounded local pipes and makes encrypted persistence explicit through a separate unprivileged lab tool. AES-GCM authenticates record contents and names. File and directory sync define local acceptance. Acknowledgment removes data only after a trusted operator or an authenticated lab peer accepts it. These choices implement a bounded subset of [ADR 0005](0005-deployment.md).

The operator supplies short-lived Ed25519-signed configuration and a separately trusted public key. Scope is bound to the endpoint and platform. A caller-provided sequence floor and bounded validity constrain replay in the lab. TLS 1.3 with mutual authentication provides loopback verification only. No organization or endpoint enrollment is implemented.

Key custody, managed sequence persistence and rotation, non-loopback service authority, representative performance and crash recovery, and unattended or signed deployment require independent validation or authorization where applicable. The staging bundle includes a read-only diagnostic unit for local review. Positive module lifecycle stimuli require explicit authorization in a disposable Ubuntu VM, independently of the delivery gates.
