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
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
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

func TestManagedSenderReloadsReceiverPolicy(t *testing.T) {
	const endpoint = "spiffe://helios.lab/rotation-test"
	const peer = "spiffe://helios.lab/receiver"
	const id = "aa001122-7788-4999-8abc-001122334455"
	now := time.Now().Truncate(time.Second)
	dir := func() string {
		t.Helper()
		p := t.TempDir()
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	issuer, issuerPEM := rotationIssuer(t, 730)
	client := EndpointTrust{URI: endpoint, Directory: dir(), IdentityDirectory: dir(), Minimum: 1, IssuerPEM: issuerPEM}
	list, err := issuer.Revocations(nil, nil, now.Add(-2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if state, err := client.ReconcileIdentity(list, nil, time.Minute, now); err != nil || state != "requested" {
		t.Fatalf("endpoint commissioning returned %q, %v", state, err)
	}
	csr, err := os.ReadFile(filepath.Join(client.IdentityDirectory, "request.pem"))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := issuer.Issue(csr, endpoint, now, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := client.ReconcileIdentity(list, leaf, time.Minute, now); err != nil || state != "activated" {
		t.Fatalf("endpoint activation returned %q, %v", state, err)
	}
	serverIdentity := func(serial int64) (ReceiverAuthority, tls.Certificate) {
		t.Helper()
		authority, root := rotationIssuer(t, serial)
		list, err := authority.Revocations(nil, nil, now.Add(-2*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		pair, _, _ := certificate(t, serial+1, authority.cert, authority.key, x509.ExtKeyUsageServerAuth)
		return ReceiverAuthority{Certificate: root, CRL: list}, pair
	}
	old, oldCert := serverIdentity(740)
	next, newCert := serverIdentity(742)
	var active atomic.Pointer[tls.Certificate]
	active.Store(&oldCert)
	var accepted atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 4096))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		accepted.Add(1)
		_ = json.NewEncoder(w).Encode(Ack{EventID: id, SHA256: fmt.Sprintf("%x", sha256.Sum256(data))})
	}))
	roots := x509.NewCertPool()
	roots.AddCert(issuer.cert)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{oldCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	// httptest uses an IP address. With no SNI the TLS stack can use the
	// first certificate directly, so select the active key in the config.
	server.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*active.Load()}, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: roots, MinVersion: tls.VersionTLS13}, nil
	}
	server.StartTLS()
	defer server.Close()
	operator, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client.Receiver = ReceiverTrust{Directory: dir(), Minimum: 1, Key: operator}
	sender, err := NewManagedReceiverSender(server.URL+"/events", peer, 1, client)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	line := []byte(`{"schema_version":"0.2","event_id":"aa001122-7788-4999-8abc-001122334455","session_id":"aa001122-7788-4999-8abc-001122334456","category":"process","type":"process.exec","action":"exec","outcome":"success","source":"linux.sched.sched_process_exec","sensor_version":"synthetic","observed_at":"2026-12-16T00:00:00Z","time":{"monotonic_ns":"1","clock":"CLOCK_MONOTONIC","quality":"monotonic_only"},"host":{"os":"linux","arch":"amd64"},"process":{"pid":1},"extensions":{"linux":{"version":"1","pid_scope":"initial_pid_namespace"}},"field_status":{"process.ppid":"unsupported","process.entity_id":"redacted","process.name":"redacted","process.exec_filename":"redacted","user.uid":"redacted","user.gid":"redacted"}}` + "\n")
	send := func(allowed bool) {
		t.Helper()
		err := sender.Send(context.Background(), line)
		if (err == nil) != allowed {
			t.Fatalf("send allowed=%v: %v", allowed, err)
		}
	}
	publish := func(revision uint64, authorities ...ReceiverAuthority) {
		t.Helper()
		bundle := ReceiverBundle{Revision: revision, Endpoint: endpoint, Receiver: peer, NotBefore: now.Unix() - 1,
			Expires: now.Unix() + 120, Authorities: authorities}
		if err := client.Receiver.Import(rotationPermit(t, signer, receiverDomain, bundle), endpoint, peer, 1, now); err != nil {
			t.Fatal(err)
		}
	}
	send(false)
	publish(1, old)
	send(true)
	active.Store(&newCert)
	send(false)
	publish(2, old, next)
	send(true)
	active.Store(&oldCert)
	send(true)
	publish(3, next)
	send(false)
	active.Store(&newCert)
	send(true)
	revoked, err := issuer.Revocations(list, leaf, now.Add(-time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err = ImportRevocations(client.Directory, issuerPEM, revoked, now); err != nil {
		t.Fatal(err)
	}
	send(false)
	if accepted.Load() != 4 {
		t.Fatalf("receiver got %d authorized posts", accepted.Load())
	}
}
