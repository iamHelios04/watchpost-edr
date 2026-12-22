package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"
)

// IssuerTransition is approved independently from both certificate issuers.
// Digests bind DER certificates, never paths. A consumed instruction cannot
// replace a different active certificate.
type IssuerTransition struct {
	Endpoint    string `json:"endpoint_uri"`
	Prior       []byte `json:"prior_leaf_sha256"`
	Issuer      []byte `json:"issuer_sha256"`
	Replacement []byte `json:"replacement_leaf_sha256"`
	Minimum     uint64 `json:"minimum_crl"`
	NotBefore   int64  `json:"not_before"`
	Expires     int64  `json:"expires"`
}

func matchesCertificate(der, digest []byte) bool {
	sum := sha256.Sum256(der)
	return bytes.Equal(sum[:], digest)
}

// TransitionIssuer is an offline maintenance transaction. Always stage
// the new issuer's CRLs in a separate directory. Keep the old CRL intact.
func (t EndpointTrust) TransitionIssuer(ticket, operator, reply []byte, now time.Time) (err error) {
	var env struct {
		Payload   []byte `json:"payload"`
		Signature []byte `json:"signature"`
	}
	var permit IssuerTransition
	if len(ticket) > 8192 || len(operator) != ed25519.PublicKeySize || !receiverCanonical(bytes.TrimSuffix(ticket, []byte("\n")), &env) ||
		!ed25519.Verify(operator, append([]byte("HELIOS lab issuer transition v1\x00"), env.Payload...), env.Signature) ||
		!receiverCanonical(env.Payload, &permit) || permit.Endpoint != t.URI || permit.Minimum == 0 || permit.Minimum != t.Minimum ||
		permit.NotBefore <= 0 || permit.NotBefore > now.Unix() || permit.Expires <= now.Unix() || permit.Expires-permit.NotBefore > 3600 ||
		len(permit.Prior) != 32 || bytes.Equal(permit.Prior, permit.Replacement) {
		return errors.New("invalid endpoint transition permit")
	}
	ca, err := singlePEM(t.IssuerPEM, "CERTIFICATE")
	if err != nil || !matchesCertificate(ca, permit.Issuer) {
		return errors.New("unauthorized endpoint issuer")
	}
	issuer, err := x509.ParseCertificate(ca)
	if err != nil || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCRLSign == 0 || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("invalid replacement issuer")
	}
	if pub, ok := issuer.PublicKey.(ed25519.PublicKey); ok && bytes.Equal(pub, operator) {
		return errors.New("issuer cannot authorize its own transition")
	}
	candidate, err := singlePEM(reply, "CERTIFICATE")
	if err != nil || !matchesCertificate(candidate, permit.Replacement) {
		return errors.New("unauthorized endpoint certificate")
	}
	store, err := OpenIdentity(t.IdentityDirectory, t.URI)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	lists, err := openPrivateDirectory(t.Directory)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lists.Close()) }()
	raw, err := lists.read("current.crl")
	if err != nil {
		return err
	}
	policy, err := NewPeerPolicy(t.URI, t.Minimum, raw)
	if err != nil || len(policy.lists) != 1 {
		return errors.New("missing replacement revocation policy")
	}
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	previous, err := store.active()
	if err != nil {
		return err
	}
	if matchesCertificate(previous.Leaf.Raw, permit.Replacement) {
		if err := policy.VerifyClient(previous, roots, now); err != nil {
			return err
		}
		return store.dir.Sync()
	}
	if !matchesCertificate(previous.Leaf.Raw, permit.Prior) {
		return errors.New("active identity changed")
	}
	return store.activateWithPermit(reply, roots, policy, now, true)
}
