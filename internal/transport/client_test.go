package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func certificate(t *testing.T, serial int64, authority *x509.Certificate, signer ed25519.PrivateKey, use x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := &x509.Certificate{
		SerialNumber: big.NewInt(serial), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if authority == nil {
		spec.IsCA = true
		spec.BasicConstraintsValid = true
		spec.KeyUsage |= x509.KeyUsageCertSign
		authority = spec
		signer = private
	} else {
		spec.ExtKeyUsage = []x509.ExtKeyUsage{use}
		spec.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, spec, authority, public, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, leaf, private
}

func TestMutualTLSAndDurableAckBinding(t *testing.T) {
	_, ca, key := certificate(t, 1, nil, nil, 0)
	server, _, _ := certificate(t, 2, ca, key, x509.ExtKeyUsageServerAuth)
	client, _, _ := certificate(t, 3, ca, key, x509.ExtKeyUsageClientAuth)
	_, other, otherKey := certificate(t, 4, nil, nil, 0)
	wrong, _, _ := certificate(t, 5, other, otherKey, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	const id = "aa001122-7788-4999-8abc-001122334455"
	line := []byte(`{"schema_version":"0.2","event_id":"aa001122-7788-4999-8abc-001122334455","session_id":"aa001122-7788-4999-8abc-001122334456","category":"process","type":"process.exec","action":"exec","outcome":"success","source":"linux.sched.sched_process_exec","sensor_version":"synthetic","observed_at":"2026-12-15T12:00:00Z","time":{"monotonic_ns":"1","clock":"CLOCK_MONOTONIC","quality":"monotonic_only"},"host":{"os":"linux","arch":"amd64"},"process":{"pid":1},"extensions":{"linux":{"version":"1","pid_scope":"initial_pid_namespace"}},"field_status":{"process.ppid":"unsupported","process.entity_id":"redacted","process.name":"redacted","process.exec_filename":"redacted","user.uid":"redacted","user.gid":"redacted"}}` + "\n")
	path := filepath.Join(t.TempDir(), "accepted")
	var wrongDigest atomic.Bool
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/events" || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, writeErr := f.Write(body)
		syncErr, closeErr := f.Sync(), f.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		digest := sha256.Sum256(body)
		if wrongDigest.Load() {
			digest[0] ^= 1
		}
		_ = json.NewEncoder(w).Encode(Ack{EventID: id, SHA256: hex.EncodeToString(digest[:])})
	}))
	peer.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS13}
	peer.StartTLS()
	defer peer.Close()
	cfg := &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{client}}
	c, err := NewLoopbackClient(peer.URL+"/events", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Send(context.Background(), line); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != string(line) {
		t.Fatal("acknowledged bytes differ")
	}
	wrongDigest.Store(true)
	if err := c.Send(context.Background(), line); err == nil {
		t.Fatal("wrong digest accepted")
	}
	bad, err := NewLoopbackClient(peer.URL+"/events", &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{wrong}})
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Close()
	if err := bad.Send(context.Background(), line); err == nil {
		t.Fatal("untrusted client certificate accepted")
	}
	if _, err := NewLoopbackClient("https://192.0.2.1:443/events", cfg); err == nil {
		t.Fatal("non-loopback target accepted")
	}
}
