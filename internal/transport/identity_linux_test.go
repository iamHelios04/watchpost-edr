//go:build linux

package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEndpointIdentityEnrollmentAndRotation(t *testing.T) {
	const identity = "spiffe://helios.lab/endpoint/one"
	now := time.Now().Truncate(time.Second)
	_, ca, signer := certificate(t, 101, nil, nil, 0)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	dir := filepath.Join(t.TempDir(), "endpoint")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := OpenIdentity(dir, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { store.Close() }()
	readRequest := func() *x509.CertificateRequest {
		t.Helper()
		data, err := store.Request()
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("no CSR returned")
		}
		csr, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || csr.CheckSignature() != nil || len(csr.URIs) != 1 || csr.URIs[0].String() != identity {
			t.Fatalf("invalid endpoint CSR: %v", err)
		}
		return csr
	}
	issue := func(csr *x509.CertificateRequest, serial int64, uri string, expiry time.Time, usage x509.ExtKeyUsage) []byte {
		t.Helper()
		endpoint, err := url.Parse(uri)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Minute), NotAfter: expiry,
			URIs: []*url.URL{endpoint}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}, ca, csr.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	first := readRequest()
	retry := readRequest()
	if !bytes.Equal(first.RawSubjectPublicKeyInfo, retry.RawSubjectPublicKeyInfo) {
		t.Fatal("pending key changed on retry")
	}
	expiry := now.Add(15 * time.Minute)
	valid := issue(first, 102, identity, expiry, x509.ExtKeyUsageClientAuth)
	for _, bad := range []struct {
		name  string
		pem   []byte
		roots *x509.CertPool
	}{
		{"wrong identity", issue(first, 103, "spiffe://other.lab/endpoint/one", expiry, x509.ExtKeyUsageClientAuth), roots},
		{"wrong usage", issue(first, 104, identity, expiry, x509.ExtKeyUsageServerAuth), roots},
		{"expired leaf", issue(first, 105, identity, now.Add(-time.Second), x509.ExtKeyUsageClientAuth), roots},
		{"wrong CA", valid, x509.NewCertPool()},
	} {
		if err := store.Activate(bad.pem, bad.roots, now); err == nil {
			t.Fatalf("%s accepted", bad.name)
		}
	}
	if err := store.Activate(valid, roots, now); err != nil {
		t.Fatal(err)
	}
	if err := store.Activate(valid, roots, now); err != nil {
		t.Fatalf("activation retry failed: %v", err)
	}
	pair, err := store.Certificate(roots, now)
	if err != nil || pair.Leaf.SerialNumber.Int64() != 102 {
		t.Fatalf("initial identity unavailable: %v", err)
	}
	if _, err := store.Certificate(roots, expiry.Add(time.Second)); err == nil {
		t.Fatal("expired identity usable")
	}
	next := readRequest()
	if next.PublicKey.(ed25519.PublicKey).Equal(first.PublicKey) {
		t.Fatal("rotation reused old key")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = OpenIdentity(dir, identity)
	if err != nil {
		t.Fatal(err)
	}
	if read := readRequest(); !bytes.Equal(next.RawSubjectPublicKeyInfo, read.RawSubjectPublicKeyInfo) {
		t.Fatal("rotation key changed across restart")
	}
	if err := store.Activate(valid, roots, now); err == nil {
		t.Fatal("old reply accepted during rotation")
	}
	short := issue(next, 106, identity, expiry.Add(-time.Minute), x509.ExtKeyUsageClientAuth)
	if err := store.Activate(short, roots, now); err == nil {
		t.Fatal("shorter rotation accepted")
	}
	pair, err = store.Certificate(roots, now)
	if err != nil || pair.Leaf.SerialNumber.Int64() != 102 {
		t.Fatalf("failed rotation replaced active identity: %v", err)
	}
	renewed := issue(next, 107, identity, expiry.Add(15*time.Minute), x509.ExtKeyUsageClientAuth)
	if err := store.Activate(renewed, roots, now); err != nil {
		t.Fatal(err)
	}
	pair, err = store.Certificate(roots, now)
	if err != nil || pair.Leaf.SerialNumber.Int64() != 107 {
		t.Fatalf("renewed identity unavailable: %v", err)
	}
	receiver, _, _ := certificate(t, 108, ca, signer, x509.ExtKeyUsageServerAuth)
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Minute), NextUpdate: now.Add(time.Minute),
	}, ca, signer)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := NewPeerPolicy("spiffe://helios.lab/receiver", 1,
		pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crl}))
	if err != nil {
		t.Fatal(err)
	}
	const eventID = "aa001122-7788-4999-8abc-001122334455"
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 || r.TLS.PeerCertificates[0].SerialNumber.Int64() != 107 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		line, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(Ack{EventID: eventID, SHA256: fmt.Sprintf("%x", sha256.Sum256(line))})
	}))
	peer.TLS = &tls.Config{
		Certificates: []tls.Certificate{receiver}, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, MinVersion: tls.VersionTLS13,
	}
	peer.StartTLS()
	defer peer.Close()
	client, err := NewManagedLoopbackClient(peer.URL+"/events", &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair},
	}, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	line := []byte(`{"schema_version":"0.2","event_id":"aa001122-7788-4999-8abc-001122334455","session_id":"aa001122-7788-4999-8abc-001122334456","category":"process","type":"process.exec","action":"exec","outcome":"success","source":"linux.sched.sched_process_exec","sensor_version":"synthetic","observed_at":"2026-12-16T00:00:00Z","time":{"monotonic_ns":"1","clock":"CLOCK_MONOTONIC","quality":"monotonic_only"},"host":{"os":"linux","arch":"amd64"},"process":{"pid":1},"extensions":{"linux":{"version":"1","pid_scope":"initial_pid_namespace"}},"field_status":{"process.ppid":"unsupported","process.entity_id":"redacted","process.name":"redacted","process.exec_filename":"redacted","user.uid":"redacted","user.gid":"redacted"}}` + "\n")
	if err := client.Send(context.Background(), line); err != nil {
		t.Fatalf("renewed identity could not send over managed mutual TLS: %v", err)
	}
}
