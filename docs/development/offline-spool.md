# Encrypted offline lab spool

Build the local tool with `go build -o build/helios-labspool ./cmd/labspool`. The agent keeps its local pipe interface. An authorized lab operator can consume that pipe separately with labspool. The spool requires a dedicated existing 0700 directory owned by the caller and a 32-byte AES key from a trusted supervisor on an inherited read-only pipe. The operator supplies the same key after restart. Key distribution, rotation, retention scheduling and enterprise custody remain open.

The tool authenticates and encrypts each validated line using Go AES-GCM with random nonces and binds ciphertext to the record name. Directory locking prevents competing tool instances. Append syncs the file, atomically renames it and syncs the directory. The logical ciphertext byte limit and record limit reject overflow. Replay preserves the original event ID and leaves the record in place. A trusted operator acknowledges only after the downstream acceptance criterion is satisfied. Explicit expiry removes beyond-retention records and reports a count. The tool stops replay of expired records. It has no background retention process.

Local tests passed for restart, encryption, wrong key, quota, incomplete write recovery, repeated replay and explicit acknowledgment. The first fixture failed the private-directory check because it used the test framework's directory directly. The corrected fixture uses an owned 0700 subdirectory. Hard power interruption, physical disk exhaustion, representative throughput and managed key custody remain pending. [Go AEAD API](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce)

### Linux process and filesystem fault tests

A killed child left one durable accepted record and a partial write. Reopening recovered precisely the partial stage, preserved the committed ciphertext and accepted the retry. In a private mount namespace the 64 KiB tmpfs fault test obtained actual ENOSPC during append. Returning freed space, reopening and replaying delivered both records. Persistent disk, reboot and physical power interruption remain open. [Fault fixture](../../internal/spool/spool_fault_linux_test.go)
