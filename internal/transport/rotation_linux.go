package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ReconcileIdentity is a single local, unattended pass. Trust roots and
// signed inputs are provisioned outside the endpoint's writable directories.
// A CSR is public but its endpoint URI is still private metadata.
func (t EndpointTrust) ReconcileIdentity(snapshot, reply []byte, lead time.Duration, now time.Time) (state string, err error) {
	if lead <= 0 || lead > 24*time.Hour || t.Minimum == 0 || !filepath.IsAbs(t.IdentityDirectory) || !filepath.IsAbs(t.Directory) || filepath.Clean(t.Directory) == filepath.Clean(t.IdentityDirectory) {
		return "", errors.New("invalid identity maintenance settings")
	}
	policy, err := NewPeerPolicy(t.URI, t.Minimum, snapshot)
	if err != nil || len(policy.lists) != 1 || policy.lists[0].Number.Uint64() < t.Minimum {
		return "", errors.New("invalid identity maintenance snapshot")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(t.IssuerPEM) {
		return "", errors.New("invalid client issuer")
	}
	if err = ImportRevocations(t.Directory, t.IssuerPEM, snapshot, now); err != nil {
		return "", err
	}
	store, err := OpenIdentity(t.IdentityDirectory, t.URI)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	// Re-read under lock. A newer revocation can arrive between import and
	// activation and must take precedence over the caller's original input.
	dir, err := openPrivateDirectory(t.Directory)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	raw, err := dir.read("current.crl")
	if err != nil {
		return "", err
	}
	policy, err = NewPeerPolicy(t.URI, t.Minimum, raw)
	if err != nil || len(policy.lists) != 1 {
		return "", errors.New("invalid persisted revocations")
	}
	issuerDER, err := singlePEM(t.IssuerPEM, "CERTIFICATE")
	if err != nil {
		return "", err
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return "", err
	}
	list := policy.lists[0]
	if !issuer.IsCA || now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) || list.CheckSignatureFrom(issuer) != nil || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || list.Number.Uint64() < t.Minimum || now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		return "", errors.New("unauthorized revocation snapshot")
	}
	current, err := store.Certificate(roots, now)
	initial := errors.Is(err, os.ErrNotExist)
	if err != nil && !initial {
		return "", err
	}
	if !initial {
		if err := policy.VerifyClient(current, roots, now); err != nil {
			return "", err
		}
	}
	const request = "request.pem"
	clearRequest := func() error {
		if err := store.root.Remove(request); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		return store.dir.Sync()
	}
	if len(reply) > 0 {
		der, err := singlePEM(reply, "CERTIFICATE")
		if err != nil {
			return "", err
		}
		if initial || !bytes.Equal(der, current.Leaf.Raw) {
			// The candidate must match the existing pending private key. An active
			// certificate, if present, has already passed the current CRL.
			if err := store.activate(reply, roots, policy, now); err != nil {
				return "", err
			}
			return "activated", clearRequest()
		}
	}
	if !initial && current.Leaf.NotAfter.After(now.Add(lead)) {
		return "current", clearRequest()
	}
	csr, err := store.Request()
	if err != nil {
		return "", err
	}
	prior, err := store.read(request)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if !bytes.Equal(prior, csr) {
		if err := store.put(request, csr); err != nil {
			return "", err
		}
	}
	return "requested", nil
}

// RotatingSender selects a currently authorized client identity for each
// delivery. The immutable peer policy is checked during every TLS handshake.
type RotatingSender struct {
	snapshot         *receiverSnapshot
	mu               sync.Mutex
	trust            EndpointTrust
	roots, peerRoots *x509.CertPool
	peer             *PeerPolicy
	target           string
	check            func(tls.Certificate, time.Time) error
	current          *Client
	leaf             []byte
	expiry           time.Time
}

func NewRotatingSender(target string, peerRoots *x509.CertPool, peer *PeerPolicy, trust EndpointTrust) (*RotatingSender, error) {
	if peer == nil || peerRoots == nil || !filepath.IsAbs(trust.IdentityDirectory) || !filepath.IsAbs(trust.Directory) || filepath.Clean(trust.IdentityDirectory) == filepath.Clean(trust.Directory) {
		return nil, errors.New("invalid rotating endpoint trust")
	}
	if _, err := loopbackTarget(target); err != nil {
		return nil, err
	}
	check, err := trust.checker()
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust.IssuerPEM) {
		return nil, errors.New("invalid rotating issuer")
	}
	return &RotatingSender{trust: trust, roots: roots, peerRoots: peerRoots.Clone(), target: target, peer: peer, check: check}, nil
}

func (r *RotatingSender) Send(ctx context.Context, line []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	store, err := OpenIdentity(r.trust.IdentityDirectory, r.trust.URI)
	if err != nil {
		return err
	}
	now := time.Now()
	pair, readErr := store.Certificate(r.roots, now)
	if readErr == nil {
		readErr = r.check(pair, time.Now())
	}
	if err := errors.Join(readErr, store.Close()); err != nil {
		return err
	}
	if _, err := r.refreshReceiver(time.Now()); err != nil {
		return err
	}
	changed := !bytes.Equal(pair.Leaf.Raw, r.leaf)
	if changed || r.current == nil {
		if changed && !pair.Leaf.NotAfter.After(r.expiry) {
			return errors.New("endpoint certificate rollback")
		}
		// Bind this connection to the exact snapshot selected before dialing.
		// Recheck its validity at handshake completion before posting data.
		peer, snapshot := r.peer, r.snapshot
		next, err := newLoopbackClient(r.target, &tls.Config{RootCAs: r.peerRoots, Certificates: []tls.Certificate{pair}}, func(state tls.ConnectionState) error {
			now := time.Now()
			if snapshot != nil {
				if err := snapshot.permits(nil, r.trust.Receiver.Minimum, now); err != nil {
					return err
				}
			}
			if err := peer.check(state, now); err != nil {
				return err
			}
			return r.check(pair, now)
		})
		if err != nil {
			return err
		}
		if r.current != nil {
			r.current.Close()
		}
		r.current, r.leaf, r.expiry = next, pair.Leaf.Raw, pair.Leaf.NotAfter
	}
	return r.current.Send(ctx, line)
}

func (r *RotatingSender) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != nil {
		r.current.Close()
		r.current = nil
		r.leaf = nil
		r.expiry = time.Time{}
	}
}

// NewManagedReceiverSender requires signed receiver state on every send.
// Empty roots are a fail-closed placeholder until the first authorized read.
func NewManagedReceiverSender(target, peer string, floor uint64, trust EndpointTrust) (*RotatingSender, error) {
	receiver := filepath.Clean(trust.Receiver.Directory)
	if receiver == filepath.Clean(trust.Directory) || receiver == filepath.Clean(trust.IdentityDirectory) {
		return nil, errors.New("receiver trust requires a separate directory")
	}
	if _, err := managedURI(peer); err != nil || floor == 0 || !filepath.IsAbs(trust.Receiver.Directory) || len(trust.Receiver.Key) != 32 || trust.Receiver.Minimum == 0 {
		return nil, errors.New("incomplete managed receiver policy")
	}
	return NewRotatingSender(target, x509.NewCertPool(), &PeerPolicy{uri: peer, floor: floor}, trust)
}
