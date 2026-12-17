//go:build linux

package delivery

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/transport"
	"helios.local/edr/schema/events"
)

// Test-only pinned self-signed peers with separate keys and roles.
func fixturePeer(t *testing.T, role x509.ExtKeyUsage) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spec := &x509.Certificate{SerialNumber: big.NewInt(int64(role)), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, spec, spec, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

func mixedLine(t *testing.T, i int) []byte {
	t.Helper()
	id := fmt.Sprintf("1f7d4b67-091d-4026-a4fc-%012x", i)
	e, err := events.ParseLine(testLine(t, id, testEndpoint))
	if err != nil {
		t.Fatal(err)
	}
	switch i % 4 {
	case 0:
		e.SchemaVersion = events.AncestryVersion
		ppid := uint32(42)
		e.Process.PPID = &ppid
		e.Process.EntityID = fmt.Sprintf("%064x", i+100)
		e.Process.ParentEntityID = fmt.Sprintf("%064x", 42)
		delete(e.FieldStatus, "process.ppid")
		delete(e.FieldStatus, "process.entity_id")
	case 1:
		e.SchemaVersion, e.Category, e.Type, e.Action, e.Source = events.SyscallVersion, "system", "system.syscall_result", "unlink", "linux.syscalls.sys_exit_unlink"
		e.Syscall = &events.SyscallResult{Name: "unlink", NegativeReturn: 2}
		e.Outcome = "failure"
	case 2:
		e.SchemaVersion, e.Category, e.Type, e.Action, e.Source = events.PipeVersion, "ipc", "ipc.pipe", "create", events.PipeSource
	case 3:
		e.SchemaVersion, e.Category, e.Type, e.Action, e.Source = events.NetworkVersion, "network", "network.connect", "connect", events.NetworkSource
		e.Network = &events.Network{Family: "ipv4", PeerAddress: "127.0.0.1", PeerPort: 443}
	}
	if i%4 != 0 {
		e.Extensions.Linux.CgroupID = "42"
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestMixedLoopbackRecovery(t *testing.T) {
	count, interval := 12, 10*time.Millisecond
	if os.Getenv("HELIOS_MIXED_MINUTE") == "1" {
		count, interval = 600, 100*time.Millisecond
	}
	dir := t.TempDir()
	queue := filepath.Join(dir, "queue")
	if err := os.Mkdir(queue, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		t.Fatal(err)
	}
	limits := spool.Limits{Records: count, Bytes: 2 << 20, Age: time.Hour}
	store, err := spool.Open(queue, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	}()
	path := filepath.Join(dir, "received")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := file.Close(); err != nil {
			t.Error(err)
		}
	}()
	directory, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := directory.Close(); err != nil {
		t.Fatal(err)
	}
	var online atomic.Bool
	var mu sync.Mutex
	accepted := map[string][32]byte{}
	duplicates, offline := 0, 0
	server, serverPool := fixturePeer(t, x509.ExtKeyUsageServerAuth)
	client, clientPool := fixturePeer(t, x509.ExtKeyUsageClientAuth)
	peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !online.Load() {
			offline++
			w.WriteHeader(503)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, events.MaxLine+1))
		e, parseErr := events.ParseLine(body)
		if err != nil || parseErr != nil || e.Host.EndpointID != testEndpoint || r.URL.Path != "/events" || r.Method != "POST" || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(400)
			return
		}
		digest := sha256.Sum256(body)
		if previous, ok := accepted[e.EventID]; ok {
			if previous != digest {
				w.WriteHeader(409)
				return
			}
			duplicates++
		} else {
			if _, err := file.Write(body); err != nil || file.Sync() != nil {
				t.Error("receiver persistence failed")
				w.WriteHeader(500)
				return
			}
			accepted[e.EventID] = digest
			// Lose the first durable acknowledgment. Return a mismatched digest
			// on the second unique record. Both records must be retried intact.
			switch len(accepted) {
			case 1:
				w.WriteHeader(503)
				return
			case 2:
				digest[0] ^= 1
			}
		}
		if err := json.NewEncoder(w).Encode(transport.Ack{EventID: e.EventID, SHA256: fmt.Sprintf("%x", digest)}); err != nil {
			t.Error(err)
		}
	}))
	peer.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientPool, MinVersion: tls.VersionTLS13}
	peer.StartTLS()
	defer peer.Close()
	sender, err := transport.NewLoopbackClient(peer.URL+"/events", &tls.Config{Certificates: []tls.Certificate{client}, RootCAs: serverPool})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	drain := New(store, sender, testEndpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	done := make(chan struct{})
	var receipt Receipt
	go func() { defer close(done); receipt = drain.Run(ctx) }()
	defer func() { cancel(); <-done }()
	expected := map[string][]byte{}
	start := time.Now()
	peak := 0
	for i := 0; i < count; i++ {
		line := mixedLine(t, i)
		e, err := events.ParseLine(line)
		if err != nil {
			t.Fatal(err)
		}
		expected[e.EventID] = line
		if err := drain.Append(line, time.Now()); err != nil {
			t.Fatal(err)
		}
		usage := store.Usage()
		peak = max(peak, usage.Records)
		if i == count/3-1 {
			if usage.Records != count/3 {
				t.Fatal("offline records lost")
			}
			deadline := time.Now().Add(3 * time.Second)
			for {
				mu.Lock()
				observed := offline > 0
				mu.Unlock()
				if observed {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("outage not observed")
				}
				time.Sleep(10 * time.Millisecond)
			}
			online.Store(true)
		}
		time.Sleep(interval)
	}
	for store.Usage().Records > 0 {
		select {
		case <-done:
			t.Fatal("drain stopped", receipt)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	if duplicates != 2 || len(accepted) != count || receipt.Retired != uint64(count) || receipt.Accepted != receipt.Retired || receipt.Unconfirmed != uint64(offline+2) || receipt.Attempts != receipt.Accepted+receipt.Unconfirmed || receipt.Blocked != "" {
		t.Fatalf("delivery %+v duplicates=%d offline=%d", receipt, duplicates, offline)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.SplitAfter(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		e, err := events.ParseLine(line)
		if err != nil || !bytes.Equal(expected[e.EventID], line) {
			t.Fatal("duplicate, corrupt or unexpected receiver row")
		}
		delete(expected, e.EventID)
	}
	if len(expected) != 0 {
		t.Fatal("missing rows", len(expected))
	}
	t.Logf("elapsed=%s unique=%d receiver_bytes=%d peak_sampled_records=%d retries=%d duplicate_retries=%d retired=%d", time.Since(start), count, len(data), peak, receipt.Unconfirmed, duplicates, receipt.Retired)
}
