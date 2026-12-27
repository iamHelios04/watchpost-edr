package governance

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Bundle is signed by an independently pinned administration key. The minimum
// accepted revision comes from the local deployment policy, never the bundle.
type Bundle struct {
	Version  string   `json:"version"`
	Revision uint64   `json:"revision"`
	From     int64    `json:"valid_from"`
	Until    int64    `json:"valid_until"`
	Registry Registry `json:"registry"`
}

func VerifyBundle(raw, signature, root []byte, floor uint64, now time.Time) ([]byte, int64, error) {
	var b Bundle
	if len(root) != ed25519.PublicKeySize || floor == 0 || len(raw) > MaxManifest ||
		!ed25519.Verify(root, raw, signature) || canonicalJSON(raw, &b) != nil ||
		b.Version != "WP-BUNDLE-1" || b.Revision < floor || b.From <= 0 || b.From > now.Unix() ||
		b.Until <= now.Unix() || b.Until-b.From > 86400 {
		return nil, 0, errors.New("invalid, expired or superseded task trust bundle")
	}
	for _, entry := range b.Registry.Authorities {
		if entry.Key == hex.EncodeToString(root) {
			return nil, 0, errors.New("administration key reused as task signer")
		}
	}
	registry, err := json.Marshal(b.Registry)
	return registry, b.Until, err
}
