package transport

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"time"
)

// LocalIssuer performs offline signing with an operator-provisioned CA.
type LocalIssuer struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

func NewLocalIssuer(certPEM, keyPEM []byte) (*LocalIssuer, error) {
	certDER, err := singlePEM(certPEM, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA || !cert.BasicConstraintsValid || len(cert.SubjectKeyId) == 0 ||
		cert.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != x509.KeyUsageCertSign|x509.KeyUsageCRLSign {
		return nil, errors.New("invalid local issuer constraints")
	}
	keyDER, err := singlePEM(keyPEM, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	defer clear(keyDER)
	key, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, err
	}
	private, ok := key.(ed25519.PrivateKey)
	if !ok || !private.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		return nil, errors.New("issuer key does not match the CA")
	}
	return &LocalIssuer{cert: cert, key: private}, nil
}

func singlePEM(raw []byte, kind string) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) > 65536 || !bytes.HasPrefix(raw, []byte("-----BEGIN "+kind+"-----")) {
		return nil, errors.New("invalid PEM type or length")
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected a single PEM block")
	}
	return block.Bytes, nil
}

// Issue verifies proof of possession and binds the certificate to the
// separately authorized URI. A fresh CSR can renew the same identity.
func (i *LocalIssuer) Issue(request []byte, approved string, now time.Time, life time.Duration) ([]byte, error) {
	uri, err := managedURI(approved)
	if err != nil {
		return nil, err
	}
	if life < time.Minute || life > 24*time.Hour || now.Before(i.cert.NotBefore) || now.Add(life).After(i.cert.NotAfter) {
		return nil, errors.New("issuance outside approved lifetime")
	}
	der, err := singlePEM(request, "CERTIFICATE REQUEST")
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil || len(csr.URIs) != 1 || csr.URIs[0].String() != approved ||
		len(csr.DNSNames)+len(csr.IPAddresses)+len(csr.EmailAddresses) != 0 {
		return nil, errors.New("request does not match authorized endpoint URI")
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || pub.Equal(i.cert.PublicKey) {
		return nil, errors.New("invalid endpoint key")
	}
	cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		NotBefore: now, NotAfter: now.Add(life), URIs: []*url.URL{uri},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, i.cert, pub, i.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), nil
}

// Revocations advances a signed full CRL. The caller serializes publication
// and supplies the current published snapshot after initial bootstrap.
func (i *LocalIssuer) Revocations(previous, revoke []byte, now time.Time) ([]byte, error) {
	if now.Before(i.cert.NotBefore) || now.Add(time.Hour).After(i.cert.NotAfter) {
		return nil, errors.New("issuer cannot cover revocation snapshot lifetime")
	}
	list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour)}
	if len(previous) != 0 {
		policy, err := NewPeerPolicy("spiffe://helios.lab/local-issuer", 1, previous)
		if err != nil || len(policy.lists) != 1 {
			return nil, errors.New("expected one previous full CRL")
		}
		prior := policy.lists[0]
		if prior.CheckSignatureFrom(i.cert) != nil || !bytes.Equal(prior.RawIssuer, i.cert.RawSubject) ||
			prior.Number.Sign() == 0 || prior.Number.Uint64() == ^uint64(0) || !now.After(prior.ThisUpdate) {
			return nil, errors.New("invalid previous issuer snapshot or clock")
		}
		list.Number.Add(prior.Number, big.NewInt(1))
		list.RevokedCertificateEntries = prior.RevokedCertificateEntries
	}
	if len(revoke) != 0 {
		der, err := singlePEM(revoke, "CERTIFICATE")
		if err != nil {
			return nil, err
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil || leaf.IsCA || leaf.CheckSignatureFrom(i.cert) != nil || !bytes.Equal(leaf.RawIssuer, i.cert.RawSubject) ||
			leaf.SerialNumber.Sign() <= 0 {
			return nil, errors.New("certificate was not issued by this authority")
		}
		if !slices.ContainsFunc(list.RevokedCertificateEntries, func(e x509.RevocationListEntry) bool {
			return e.SerialNumber.Cmp(leaf.SerialNumber) == 0
		}) {
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{
				SerialNumber: leaf.SerialNumber, RevocationTime: now,
			})
		}
	}
	if len(list.RevokedCertificateEntries) > 256 {
		return nil, errors.New("issuer revocation capacity exhausted")
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, i.cert, crypto.Signer(i.key))
	if err != nil {
		return nil, err
	}
	result := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	if len(result) > 65536 {
		return nil, errors.New("revocation snapshot exceeds maximum size")
	}
	return result, nil
}
