//go:build linux

package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pendingIdentity = "pending-key.pem"
	activeIdentity  = "active-identity.pem"
	maxIdentitySize = 64 << 10
)

// IdentityStore owns endpoint-side keys in a private laboratory directory.
type IdentityStore struct {
	*privateDirectory
	uri *url.URL
}

type privateDirectory struct {
	root *os.Root
	dir  *os.File
}

func OpenIdentity(path, identity string) (*IdentityStore, error) {
	uri, err := managedURI(identity)
	if err != nil {
		return nil, err
	}
	dir, err := openPrivateDirectory(path)
	if err != nil {
		return nil, err
	}
	return &IdentityStore{privateDirectory: dir, uri: uri}, nil
}

func openPrivateDirectory(path string) (_ *privateDirectory, err error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	store := &privateDirectory{root: root}
	defer func() {
		if err != nil {
			err = errors.Join(err, store.Close())
		}
	}()
	store.dir, err = root.Open(".")
	if err != nil {
		return nil, err
	}
	stat, err := store.dir.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || stat.Mode().Perm() != 0700 {
		return nil, errors.New("identity store must be an owned private directory")
	}
	if err := unix.Flock(int(store.dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *privateDirectory) Close() error {
	if s.dir == nil {
		return s.root.Close()
	}
	return errors.Join(s.dir.Close(), s.root.Close())
}

func (s *privateDirectory) read(name string) ([]byte, error) {
	f, err := s.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0600 || info.Size() < 1 || info.Size() > maxIdentitySize {
		return nil, errors.Join(errors.New("invalid private identity material"), f.Close())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxIdentitySize+1))
	err = errors.Join(err, f.Close())
	if err != nil || int64(len(raw)) != info.Size() {
		clear(raw)
		return nil, errors.Join(errors.New("cannot read identity snapshot"), err)
	}
	return raw, nil
}

func (s *privateDirectory) put(name string, data []byte) error {
	if len(data) == 0 || len(data) > maxIdentitySize {
		return errors.New("identity snapshot exceeds size limit")
	}
	const temp = ".next-identity"
	if err := s.root.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := s.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := s.root.Rename(temp, name); err != nil {
		return err
	}
	return s.dir.Sync()
}

func privateKey(raw []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid pending identity key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	clear(block.Bytes)
	ed, ok := key.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("unsupported pending identity key")
	}
	return ed, nil
}

func identityKeyPair(cert, key []byte) (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
	return pair, err
}

func (s *IdentityStore) active() (tls.Certificate, error) {
	raw, err := s.read(activeIdentity)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(raw)
	pair, err := identityKeyPair(raw, raw)
	if err != nil {
		return tls.Certificate{}, errors.New("invalid active identity snapshot")
	}
	if len(pair.Leaf.URIs) != 1 || pair.Leaf.URIs[0].String() != s.uri.String() {
		return tls.Certificate{}, errors.New("active identity URI mismatch")
	}
	return pair, nil
}

// Request returns a CSR for a distinct pending key. Repeating a request after
// interruption preserves the pending public key so its signed reply can finish.
func (s *IdentityStore) Request() ([]byte, error) {
	active, activeErr := s.active()
	if activeErr != nil && !errors.Is(activeErr, os.ErrNotExist) {
		return nil, activeErr
	}
	raw, err := s.read(pendingIdentity)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var key ed25519.PrivateKey
	if err == nil {
		key, err = privateKey(raw)
		clear(raw)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		if active.Leaf != nil && key.Public().(ed25519.PublicKey).Equal(active.Leaf.PublicKey) {
			key = nil
		}
	}
	if key == nil {
		_, key, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		defer clear(key)
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		defer clear(der)
		material := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		defer clear(material)
		if err := s.put(pendingIdentity, material); err != nil {
			return nil, err
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{s.uri}}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func (s *IdentityStore) verify(pair tls.Certificate, roots *x509.CertPool, now time.Time) error {
	leaf := pair.Leaf
	if roots == nil || leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != s.uri.String() ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || len(leaf.ExtKeyUsage) != 1 ||
		leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(pair.Certificate) > 8 {
		return errors.New("certificate does not authorize the endpoint identity")
	}
	intermediates := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	return err
}

// Activate validates an issued certificate against the pending key and explicit
// client CA roots before atomically activating the new private identity.
func (s *IdentityStore) Activate(certificates []byte, roots *x509.CertPool, now time.Time) error {
	return s.activate(certificates, roots, nil, now)
}

// ActivateRenewal requires both the active and replacement credentials to be
// currently authorized. Recovery of expired identities needs explicit enrollment.
func (s *IdentityStore) ActivateRenewal(certificates []byte, roots *x509.CertPool, policy *PeerPolicy, now time.Time) error {
	active, err := s.Certificate(roots, now)
	if err != nil {
		return err
	}
	if err := policy.VerifyClient(active, roots, now); err != nil {
		return err
	}
	return s.activate(certificates, roots, policy, now)
}

func (s *IdentityStore) activate(certificates []byte, roots *x509.CertPool, policy *PeerPolicy, now time.Time) error {
	return s.activateWithPermit(certificates, roots, policy, now, false)
}

// A separate operator permit allows a shorter-lived replacement during recovery.
func (s *IdentityStore) activateWithPermit(certificates []byte, roots *x509.CertPool, policy *PeerPolicy, now time.Time, recovery bool) error {
	if len(certificates) > maxIdentitySize || !bytes.HasSuffix(bytes.TrimSpace(certificates), []byte("-----END CERTIFICATE-----")) {
		return errors.New("invalid issued certificate PEM")
	}
	// Accept only certificate blocks. In particular, never copy unsolicited
	// private keys from the import into the endpoint's active identity.
	for rest := bytes.TrimSpace(certificates); len(rest) != 0; rest = bytes.TrimSpace(rest) {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return errors.New("invalid issued chain")
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return errors.New("invalid issued chain")
		}
		rest = next
	}
	key, err := s.read(pendingIdentity)
	if err != nil {
		return err
	}
	defer clear(key)
	pair, err := identityKeyPair(certificates, key)
	if err != nil {
		return errors.New("certificate does not match pending endpoint key")
	}
	if err := s.verify(pair, roots, now); err != nil {
		return err
	}
	if policy != nil {
		if err := policy.VerifyClient(pair, roots, now); err != nil {
			return err
		}
	}
	current, err := s.active()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if current.Leaf != nil && bytes.Equal(current.Leaf.Raw, pair.Leaf.Raw) {
		return s.dir.Sync()
	}
	if current.Leaf != nil && (!recovery && !pair.Leaf.NotAfter.After(current.Leaf.NotAfter) ||
		bytes.Equal(current.Leaf.RawSubjectPublicKeyInfo, pair.Leaf.RawSubjectPublicKeyInfo)) {
		return errors.New("replacement identity must use a fresh key and extend expiry")
	}
	material := append(bytes.Clone(key), certificates...)
	defer clear(material)
	return s.put(activeIdentity, material)
}

func (s *IdentityStore) Certificate(roots *x509.CertPool, now time.Time) (tls.Certificate, error) {
	pair, err := s.active()
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := s.verify(pair, roots, now); err != nil {
		return tls.Certificate{}, err
	}
	return pair, nil
}

// PublishRevocations serializes CRL creation and publishes a verified next
// snapshot atomically in an operator-owned issuer state directory.
func (i *LocalIssuer) PublishRevocations(path string, revoke []byte, now time.Time) (_ []byte, err error) {
	dir, err := openPrivateDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	const current = "current.crl"
	previous, err := dir.read(current)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	next, err := i.Revocations(previous, revoke, now)
	if err != nil {
		return nil, err
	}
	if err := dir.put(current, next); err != nil {
		return nil, err
	}
	return next, nil
}

// ImportRevocations accepts a current full CRL for a pinned direct issuer.
// The last accepted list is also the local rollback floor.
func ImportRevocations(path string, pinned, raw []byte, now time.Time) (err error) {
	der, err := singlePEM(pinned, "CERTIFICATE")
	if err != nil {
		return err
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	parse := func(data []byte) (*x509.RevocationList, error) {
		policy, err := NewPeerPolicy("spiffe://helios.lab/revocation-import", 1, data)
		if err != nil || len(policy.lists) != 1 {
			return nil, errors.New("expected one full signed CRL")
		}
		list := policy.lists[0]
		if list.Number.Sign() <= 0 || list.CheckSignatureFrom(issuer) != nil || !bytes.Equal(list.RawIssuer, issuer.RawSubject) {
			return nil, errors.New("CRL does not match pinned issuer")
		}
		return list, nil
	}
	next, err := parse(raw)
	if err != nil {
		return err
	}
	if now.Before(issuer.NotBefore) || !now.Before(issuer.NotAfter) || now.Before(next.ThisUpdate) || !now.Before(next.NextUpdate) {
		return errors.New("CRL or issuer outside current validity")
	}
	dir, err := openPrivateDirectory(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	const name = "current.crl"
	prior, err := dir.read(name)
	if err == nil {
		old, err := parse(prior)
		if err != nil {
			return err
		}
		if bytes.Equal(next.Raw, old.Raw) {
			return dir.dir.Sync()
		}
		if next.Number.Cmp(old.Number) <= 0 || !next.ThisUpdate.After(old.ThisUpdate) {
			return errors.New("CRL rollback, conflict or clock regression")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return dir.put(name, raw)
}
