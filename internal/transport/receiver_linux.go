package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// ReceiverBundle is an offline operator authorization for exactly one
// client and receiver. It never authorizes a new delivery address.
type ReceiverBundle struct {
	Revision    uint64              `json:"revision"`
	Endpoint    string              `json:"endpoint_uri"`
	Receiver    string              `json:"receiver_uri"`
	NotBefore   int64               `json:"not_before"`
	Expires     int64               `json:"expires"`
	Authorities []ReceiverAuthority `json:"authorities"`
}
type ReceiverAuthority struct {
	Certificate []byte `json:"certificate_pem"`
	CRL         []byte `json:"crl_pem"`
}
type ReceiverTrust struct {
	Directory string
	Minimum   uint64
	Key       []byte
}
type receiverSnapshot struct {
	digest      [32]byte
	revision    uint64
	from, until int64
	roots       *x509.CertPool
	policy      *PeerPolicy
	lists       map[[32]byte]*x509.RevocationList
}

const receiverFile = "receiver-trust.json"
const receiverDomain = "HELIOS lab receiver trust v1\x00"

func receiverCanonical(raw []byte, out any) bool {
	if json.Unmarshal(raw, out) != nil {
		return false
	}
	encoded, err := json.Marshal(out)
	return err == nil && bytes.Equal(encoded, raw)
}

func (t ReceiverTrust) parse(raw []byte, endpoint, peer string, floor uint64) (*receiverSnapshot, error) {
	var envelope struct {
		Payload   []byte `json:"payload"`
		Signature []byte `json:"signature"`
	}
	var b ReceiverBundle
	if len(raw) > maxIdentitySize || len(t.Key) != ed25519.PublicKeySize || t.Minimum == 0 || floor == 0 ||
		!receiverCanonical(raw, &envelope) || !ed25519.Verify(t.Key, append([]byte(receiverDomain), envelope.Payload...), envelope.Signature) ||
		!receiverCanonical(envelope.Payload, &b) || b.Revision == 0 || b.Endpoint != endpoint || b.Receiver != peer || b.Endpoint == b.Receiver ||
		b.NotBefore <= 0 || b.Expires <= b.NotBefore || len(b.Authorities) < 1 || len(b.Authorities) > 2 {
		return nil, errors.New("invalid receiver authorization")
	}
	if _, err := managedURI(endpoint); err != nil {
		return nil, err
	}
	out := &receiverSnapshot{digest: sha256.Sum256(raw), revision: b.Revision, from: b.NotBefore, until: b.Expires, roots: x509.NewCertPool(), lists: make(map[[32]byte]*x509.RevocationList), policy: &PeerPolicy{uri: peer, floor: floor}}
	for _, a := range b.Authorities {
		der, err := singlePEM(a.Certificate, "CERTIFICATE")
		if err != nil {
			return nil, err
		}
		issuer, err := x509.ParseCertificate(der)
		if err != nil || !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCertSign == 0 || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
			return nil, errors.New("invalid receiver CA")
		}
		p, err := NewPeerPolicy(peer, floor, a.CRL)
		if err != nil || len(p.lists) != 1 {
			return nil, errors.New("expected one receiver CRL per CA")
		}
		list := p.lists[0]
		key := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
		if out.lists[key] != nil || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || list.CheckSignatureFrom(issuer) != nil || list.Number.Sign() <= 0 ||
			list.ThisUpdate.Unix() > b.NotBefore || list.NextUpdate.Unix() < b.Expires || issuer.NotBefore.Unix() > b.NotBefore || issuer.NotAfter.Unix() < b.Expires {
			return nil, errors.New("invalid receiver CA or CRL coverage")
		}
		out.lists[key] = list
		out.policy.lists = append(out.policy.lists, list)
		out.roots.AddCert(issuer)
	}
	return out, nil
}
func (s *receiverSnapshot) permits(previous *receiverSnapshot, minimum uint64, now time.Time) error {
	if s.revision < minimum || now.Unix() < s.from || now.Unix() >= s.until {
		return errors.New("receiver policy stale or outside validity")
	}
	if previous != nil && (s.revision < previous.revision || s.revision == previous.revision && s.digest != previous.digest || s.from < previous.from) {
		return errors.New("receiver policy rollback or conflict")
	}
	for key, list := range s.lists {
		if list.Number.Uint64() < s.policy.floor {
			return errors.New("receiver CRL below floor")
		}
		if previous != nil {
			old := previous.lists[key]
			if old != nil && !bytes.Equal(old.Raw, list.Raw) && (list.Number.Cmp(old.Number) <= 0 || !list.ThisUpdate.After(old.ThisUpdate)) {
				return errors.New("receiver CRL rollback or conflict")
			}
		}
	}
	return nil
}

// Import atomically publishes a validated receiver snapshot. The signed
// predecessor is the local floor even after its validity period ends.
func (t ReceiverTrust) Import(raw []byte, endpoint, peer string, floor uint64, now time.Time) (err error) {
	if !filepath.IsAbs(t.Directory) {
		return errors.New("absolute receiver directory required")
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	next, err := t.parse(raw, endpoint, peer, floor)
	if err != nil {
		return err
	}
	dir, err := openPrivateDirectory(t.Directory)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	var old *receiverSnapshot
	prior, err := dir.read(receiverFile)
	if err == nil {
		old, err = t.parse(prior, endpoint, peer, floor)
		if err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := next.permits(old, t.Minimum, now); err != nil {
		return err
	}
	if old != nil && old.digest == next.digest {
		return dir.dir.Sync()
	}
	return dir.put(receiverFile, raw)
}

func (r *RotatingSender) refreshReceiver(now time.Time) (bool, error) {
	trust := r.trust.Receiver
	if trust.Directory == "" {
		return false, nil
	}
	dir, err := openPrivateDirectory(trust.Directory)
	if err != nil {
		return false, err
	}
	raw, err := dir.read(receiverFile)
	if err = errors.Join(err, dir.Close()); err != nil {
		return false, err
	}
	if r.snapshot != nil && sha256.Sum256(raw) == r.snapshot.digest {
		return false, r.snapshot.permits(nil, trust.Minimum, now)
	}
	next, err := trust.parse(raw, r.trust.URI, r.peer.uri, r.peer.floor)
	if err != nil {
		return false, err
	}
	if err := next.permits(r.snapshot, trust.Minimum, now); err != nil {
		return false, err
	}
	r.snapshot, r.peerRoots, r.peer = next, next.roots, next.policy
	// A failed client rebuild must never leave the previous CA set usable.
	if r.current != nil {
		r.current.Close()
		r.current = nil
	}
	return true, nil
}
