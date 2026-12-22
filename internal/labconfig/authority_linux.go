package labconfig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"time"

	"helios.local/edr/schema/events"
)

const authorityDomain = "HELIOS lab configuration authority v1\x00"

// Authority is signed separately from a collector configuration. An absent
// signer suspends future starts until a later operator authorization.
type Authority struct {
	Version   int    `json:"version"`
	Endpoint  string `json:"endpoint"`
	Audience  string `json:"audience"`
	Revision  uint64 `json:"revision"`
	Minimum   uint64 `json:"minimum"`
	Maximum   uint64 `json:"maximum"`
	NotBefore int64  `json:"not_before"`
	Expires   int64  `json:"expires"`
	Signer    []byte `json:"signer,omitempty"`
}

func verifyAuthority(raw, root []byte, endpoint, audience string) (Authority, error) {
	var e Envelope
	var a Authority
	if len(root) != ed25519.PublicKeySize || len(raw) > 2048 || !canonical(raw, &e) ||
		!ed25519.Verify(root, append([]byte(authorityDomain), e.Payload...), e.Signature) ||
		!canonical(e.Payload, &a) || a.Version != 1 || !events.ValidUUID(endpoint) || a.Endpoint != endpoint ||
		a.Audience != audience || a.Revision == 0 || a.Minimum == 0 || a.Maximum < a.Minimum ||
		a.NotBefore <= 0 || a.Expires <= a.NotBefore || a.Expires-a.NotBefore > 86400 ||
		(len(a.Signer) != 0 && len(a.Signer) != ed25519.PublicKeySize) || bytes.Equal(a.Signer, root) {
		return Authority{}, errors.New("invalid configuration authority")
	}
	return a, nil
}

// InstallAuthority authenticates a new delegation or suspension under the
// operator root. It never loads BPF or launches a collector.
func InstallAuthority(path string, raw, root []byte, endpoint, audience string, now time.Time) error {
	if len(raw) > 2048 {
		return errors.New("oversize configuration authority")
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	a, err := verifyAuthority(raw, root, endpoint, audience)
	if err != nil || now.Unix() < a.NotBefore || now.Unix() >= a.Expires {
		return errors.New("invalid or expired authority update")
	}
	return changeState(path, endpoint, audience, now, func(old checkpoint) (checkpoint, error) {
		if len(old.Authorization) > 0 {
			prev, err := verifyAuthority(old.Authorization, root, endpoint, audience)
			if err != nil || a.Revision < prev.Revision || a.Minimum < prev.Minimum || (a.Revision == prev.Revision && !bytes.Equal(raw, old.Authorization)) {
				return checkpoint{}, errors.New("configuration authority rollback or conflict")
			}
		}
		old.Authorization = raw
		return old, nil
	})
}

func VerifySession(path string, data, root []byte, endpoint, audience string, minimum, revision uint64, now time.Time) (Settings, error) {
	return (&Lease{}).Verify(path, data, root, endpoint, audience, minimum, revision, now)
}

// Lease pins the exact signed policy and delegation accepted in the same
// transaction as the sequence floor. It never contains signing secrets.
type Lease struct {
	path     string
	accepted checkpoint
	expires  int64
}

func (l *Lease) Verify(path string, data, root []byte, endpoint, audience string, minimum, revision uint64, now time.Time) (Settings, error) {
	*l = Lease{}
	var accepted checkpoint
	var result Settings
	err := changeState(path, endpoint, audience, now, func(old checkpoint) (checkpoint, error) {
		key := root
		var a Authority
		if len(old.Authorization) > 0 {
			var err error
			a, err = verifyAuthority(old.Authorization, root, endpoint, audience)
			if err != nil || a.Revision < revision || len(a.Signer) == 0 || now.Unix() < a.NotBefore || now.Unix() >= a.Expires {
				return checkpoint{}, errors.New("configuration authority unavailable")
			}
			key = a.Signer
			if minimum == 0 {
				return checkpoint{}, errors.New("missing operator floor")
			}
			minimum = max(minimum, a.Minimum)
		} else if revision != 0 {
			return checkpoint{}, errors.New("configuration authority required")
		}
		s, err := Verify(data, key, endpoint, audience, minimum, now)
		if err != nil {
			return checkpoint{}, err
		}
		if len(old.Authorization) > 0 && (s.Sequence > a.Maximum || s.Expires > a.Expires || s.NotBefore < a.NotBefore) {
			return checkpoint{}, errors.New("configuration outside delegation")
		}
		// Existing checkpoints hash the canonical settings payload.
		var env Envelope
		if !canonical(bytes.TrimSuffix(data, []byte("\n")), &env) {
			return checkpoint{}, errors.New("invalid settings envelope")
		}
		digest := sha256.Sum256(env.Payload)
		if s.Sequence < old.Sequence || (s.Sequence == old.Sequence && digest != old.Digest) {
			return checkpoint{}, errors.New("configuration rollback or conflict")
		}
		old.Sequence, old.Digest = s.Sequence, digest
		result = s
		accepted = old
		return old, nil
	})
	if err != nil {
		return Settings{}, err
	}
	accepted.Observed = now.Unix()
	*l = Lease{path: path, accepted: accepted, expires: result.Expires}
	return result, nil
}
