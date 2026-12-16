package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"testing"
	"time"
)

func TestLocalIssuerEnforcesEndpointRevocation(t *testing.T) {
	const identity = "spiffe://helios.lab/endpoint/test"
	_, ca, signer := certificate(t, 500, nil, nil, 0)
	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewLocalIssuer(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse(identity)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{uri}}, key)
	if err != nil {
		t.Fatal(err)
	}
	request := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	now := time.Now().UTC().Truncate(time.Second)
	cert, err := issuer.Issue(request, identity, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pair := tls.Certificate{Leaf: leaf, Certificate: [][]byte{leaf.Raw}, PrivateKey: key}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	// Use snapshots covering the test clock, within the CA fixture's expiry.
	snapshotTime := now.Add(-10 * time.Second)
	first, err := issuer.Revocations(nil, nil, snapshotTime)
	if err != nil {
		t.Fatal(err)
	}
	before, err := NewPeerPolicy(identity, 1, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := before.VerifyClient(pair, roots, now); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Revocations(first, cert, snapshotTime); err == nil {
		t.Fatal("non-advancing CRL clock accepted")
	}
	second, err := issuer.Revocations(first, cert, snapshotTime.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	after, err := NewPeerPolicy(identity, 2, second)
	if err != nil {
		t.Fatal(err)
	}
	if err := after.VerifyClient(pair, roots, now); err == nil {
		t.Fatal("revoked local certificate accepted")
	}
}
