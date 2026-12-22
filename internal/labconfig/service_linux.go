package labconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"time"

	"helios.local/edr/schema/events"
)

// ServicePolicy signs the exact launcher argument vector. An omitted,
// repeated or reordered flag changes the authorization. No shell expansion.
type ServicePolicy struct {
	Endpoint  string   `json:"endpoint"`
	Revision  uint64   `json:"revision"`
	NotBefore int64    `json:"not_before"`
	Expires   int64    `json:"expires"`
	Arguments []string `json:"arguments"`
}

const serviceDomain = "HELIOS linux amd64 service v1\x00"

func (l *Lease) AdmitService(path string, raw, key []byte, endpoint string, minimum uint64, args []string, now time.Time) (time.Time, error) {
	*l = Lease{}
	var env Envelope
	var p ServicePolicy
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	if len(raw) > MaxEnvelope || len(key) != ed25519.PublicKeySize || !canonical(raw, &env) ||
		!ed25519.Verify(key, append([]byte(serviceDomain), env.Payload...), env.Signature) ||
		!canonical(env.Payload, &p) || !events.ValidUUID(endpoint) || p.Endpoint != endpoint ||
		minimum == 0 || p.Revision < minimum || p.NotBefore <= 0 || p.NotBefore > now.Unix() || p.Expires <= now.Unix() ||
		p.Expires-p.NotBefore > 31*86400 || len(p.Arguments) != len(args) || len(args) == 0 || args[len(args)-1] != "supervise" {
		return time.Time{}, errors.New("invalid service authorization")
	}
	for i, arg := range args {
		if arg != p.Arguments[i] {
			return time.Time{}, errors.New("unauthorized launcher options")
		}
	}
	const audience = "linux/amd64/durable"
	digest := sha256.Sum256(raw)
	var accepted checkpoint
	err := changeState(path, endpoint, audience, now, func(old checkpoint) (checkpoint, error) {
		if old.Sequence > p.Revision || old.Sequence == p.Revision && old.Digest != digest || len(old.Authorization) != 0 {
			return checkpoint{}, errors.New("service policy rollback or conflict")
		}
		old.Sequence, old.Digest, old.Observed = p.Revision, digest, now.Unix()
		accepted = old
		return old, nil
	})
	if err != nil {
		return time.Time{}, err
	}
	*l = Lease{path: path, accepted: accepted, expires: p.Expires}
	return time.Unix(p.Expires, 0), nil
}

func (l *Lease) Revision() uint64 { return l.accepted.Sequence }
