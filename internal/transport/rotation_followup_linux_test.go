package transport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func rotationIssuer(t *testing.T, serial int64) (*LocalIssuer, []byte) {
	t.Helper()
	_, ca, key := certificate(t, serial, nil, nil, 0)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
	issuer, err := NewLocalIssuer(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return issuer, certPEM
}

func rotationPermit(t *testing.T, key ed25519.PrivateKey, domain string, policy any) []byte {
	t.Helper()
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	env := struct {
		Payload   []byte `json:"payload"`
		Signature []byte `json:"signature"`
	}{raw, ed25519.Sign(key, append([]byte(domain), raw...))}
	result, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestManagedIdentityMaintenanceAndIssuerRecovery(t *testing.T) {
	const uri = "spiffe://helios.lab/rotating-endpoint"
	now := time.Now().UTC().Truncate(time.Second)
	first, pemA := rotationIssuer(t, 700)
	second, pemB := rotationIssuer(t, 701)
	path, listA, listB := t.TempDir(), t.TempDir(), t.TempDir()
	for _, dir := range []string{path, listA, listB} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	trust := EndpointTrust{URI: uri, Directory: listA, IdentityDirectory: path, Minimum: 1, IssuerPEM: pemA}
	crl, err := first.Revocations(nil, nil, now.Add(-2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	refresh := func(expect string, reply []byte, when time.Time) {
		t.Helper()
		state, err := trust.ReconcileIdentity(crl, reply, 5*time.Minute, when)
		if err != nil || state != expect {
			t.Fatalf("maintenance returned %q, %v, expected %q", state, err, expect)
		}
	}
	request := func() []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(path, "request.pem"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	issue := func(issuer *LocalIssuer, csr []byte, life time.Duration) []byte {
		t.Helper()
		cert, err := issuer.Issue(csr, uri, now, life)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	refresh("requested", nil, now)
	csr := request()
	refresh("requested", nil, now)
	if !bytes.Equal(csr, request()) {
		t.Fatal("request changed before issuance")
	}
	original := issue(first, csr, 10*time.Minute)
	refresh("activated", original, now)
	if _, err := os.Stat(filepath.Join(path, "request.pem")); !os.IsNotExist(err) {
		t.Fatal("completed request was retained")
	}
	refresh("current", nil, now)
	refresh("requested", original, now.Add(6*time.Minute))
	renewal := request()
	if bytes.Equal(renewal, csr) {
		t.Fatal("renewal reused pending identity")
	}
	crlRevoked, err := first.Revocations(crl, original, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = trust.ReconcileIdentity(crlRevoked, nil, 5*time.Minute, now); err == nil {
		t.Fatal("maintenance accepted revoked active leaf")
	}
	if _, err = trust.ReconcileIdentity(crl, nil, 5*time.Minute, now); err == nil {
		t.Fatal("stale revocation list accepted")
	}
	replacement := issue(second, renewal, 3*time.Minute)
	newCRL, err := second.Revocations(nil, nil, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err = ImportRevocations(listB, pemB, newCRL, now); err != nil {
		t.Fatal(err)
	}
	newTrust := EndpointTrust{URI: uri, Directory: listB, IdentityDirectory: path, Minimum: 1, IssuerPEM: pemB}
	operator, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(raw []byte) []byte {
		t.Helper()
		der, err := singlePEM(raw, "CERTIFICATE")
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		return sum[:]
	}
	permit := IssuerTransition{Endpoint: uri, Prior: digest(original), Issuer: digest(pemB), Replacement: digest(replacement),
		Minimum: 1, NotBefore: now.Unix() - 1, Expires: now.Unix() + 60}
	const domain = "HELIOS lab issuer transition v1\x00"
	bad := permit
	bad.Issuer = permit.Prior
	if err = newTrust.TransitionIssuer(rotationPermit(t, signer, domain, bad), operator, replacement, now); err == nil {
		t.Fatal("unapproved issuer accepted")
	}
	auth := rotationPermit(t, signer, domain, permit)
	for range 2 {
		if err = newTrust.TransitionIssuer(auth, operator, replacement, now); err != nil {
			t.Fatal(err)
		}
	}
	if err = newTrust.TransitionIssuer(auth, operator, replacement, now.Add(time.Minute)); err == nil {
		t.Fatal("expired recovery permit accepted")
	}
}

func TestReceiverTrustOverlapAndRollback(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	operator, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	authority := func(serial int64) ReceiverAuthority {
		t.Helper()
		ca, pem := rotationIssuer(t, serial)
		crl, err := ca.Revocations(nil, nil, now.Add(-2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		return ReceiverAuthority{Certificate: pem, CRL: crl}
	}
	old, next := authority(710), authority(711)
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	trust := ReceiverTrust{Directory: dir, Minimum: 1, Key: operator}
	const endpoint = "spiffe://helios.lab/rotating-endpoint"
	const receiver = "spiffe://helios.lab/receiver"
	bundle := ReceiverBundle{Endpoint: endpoint, Receiver: receiver, NotBefore: now.Unix() - 1, Expires: now.Unix() + 40}
	var originals [][]byte
	for i, cas := range [][]ReceiverAuthority{{old}, {old, next}, {next}} {
		bundle.Revision = uint64(i + 1)
		bundle.Authorities = cas
		raw := rotationPermit(t, signer, receiverDomain, bundle)
		originals = append(originals, raw)
		if err = trust.Import(raw, endpoint, receiver, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	if err = trust.Import(originals[1], endpoint, receiver, 1, now); err == nil {
		t.Fatal("receiver authorization rolled back")
	}
	if err = trust.Import(originals[2], endpoint, "spiffe://helios.lab/other", 1, now); err == nil {
		t.Fatal("wrong receiver accepted")
	}
	if err = trust.Import(originals[2], endpoint, receiver, 1, now.Add(time.Minute)); err == nil {
		t.Fatal("expired receiver authorization accepted")
	}
}
