//go:build linux

package transport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"time"
)

// EndpointTrust describes an operator-provisioned, direct endpoint issuer.
// Directory receives signed snapshots through ImportRevocations.
type EndpointTrust struct {
	Receiver          ReceiverTrust
	IdentityDirectory string
	Directory         string
	URI               string
	Minimum           uint64
	IssuerPEM         []byte
}

// NewLiveLoopbackClient gates each send on a fresh read of the endpoint CRL.
// A missing or invalid snapshot pauses delivery without stopping collection.
func NewLiveLoopbackClient(target string, identity *tls.Config, peer *PeerPolicy, trust EndpointTrust) (*Client, error) {
	client, err := NewManagedLoopbackClient(target, identity, peer)
	if err != nil {
		return nil, err
	}
	check, err := trust.verifier(identity.Certificates[0])
	if err != nil {
		client.Close()
		return nil, err
	}
	client.authorize = check
	return client, nil
}

func (t EndpointTrust) verifier(pair tls.Certificate) (func(time.Time) error, error) {
	if len(pair.Certificate) == 0 {
		return nil, errors.New("missing endpoint certificate")
	}
	check, err := t.checker()
	if err != nil {
		return nil, err
	}
	return func(now time.Time) error { return check(pair, now) }, nil
}

// Keep one high-water mark across leaf replacement.
func (t EndpointTrust) checker() (func(tls.Certificate, time.Time) error, error) {
	if _, err := managedURI(t.URI); err != nil || t.Minimum == 0 || t.Directory == "" {
		return nil, errors.New("invalid endpoint trust settings")
	}
	der, err := singlePEM(t.IssuerPEM, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil, errors.New("invalid endpoint issuer")
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	var mu sync.Mutex
	var last *x509.RevocationList
	return func(pair tls.Certificate, now time.Time) error {
		mu.Lock()
		defer mu.Unlock()
		dir, err := openPrivateDirectory(t.Directory)
		if err != nil {
			return err
		}
		raw, err := dir.read("current.crl")
		if err = errors.Join(err, dir.Close()); err != nil {
			return err
		}
		policy, err := NewPeerPolicy(t.URI, t.Minimum, raw)
		if err != nil || len(policy.lists) != 1 {
			return errors.New("expected one endpoint CRL")
		}
		next := policy.lists[0]
		if !bytes.Equal(next.RawIssuer, issuer.RawSubject) || next.CheckSignatureFrom(issuer) != nil || next.Number.Uint64() < t.Minimum {
			return errors.New("untrusted endpoint CRL")
		}
		if last != nil && !bytes.Equal(next.Raw, last.Raw) && (next.Number.Cmp(last.Number) <= 0 || !next.ThisUpdate.After(last.ThisUpdate)) {
			return errors.New("endpoint CRL rollback or conflict")
		}
		// A signed revocation must advance the floor even when it denies this leaf.
		last = next
		return policy.VerifyClient(pair, roots, now)
	}, nil
}
