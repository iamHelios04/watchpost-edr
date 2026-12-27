//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"helios.local/edr/internal/transport"
	"helios.local/edr/schema/events"
)

func TestIngestion(t *testing.T) {
	line, err := os.ReadFile("../../schema/events/testdata/compat/additive-exec.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	event, err := events.ParseLine(line)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Raw: []byte("authorized leaf fixture")}
	open := func() *receiver {
		t.Helper()
		r, err := openStore(dir, event.Host.EndpointID, sha256.Sum256(cert.Raw))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.dir.Close() })
		return r
	}
	r := open()
	if second, err := openStore(dir, r.endpoint, r.pin); err == nil {
		_ = second.dir.Close()
		t.Fatal("store lock allowed a second writer")
	}
	send := func(payload []byte, leaf *x509.Certificate, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "https://localhost/events", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/x-ndjson")
		if leaf != nil {
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}}
		}
		out := httptest.NewRecorder()
		r.ServeHTTP(out, req)
		if out.Code != want {
			t.Fatalf("response = %d, want %d", out.Code, want)
		}
		if want == http.StatusOK {
			var ack transport.Ack
			sum := sha256.Sum256(payload)
			if err := json.Unmarshal(out.Body.Bytes(), &ack); err != nil || ack.EventID != event.EventID || ack.SHA256 != hex.EncodeToString(sum[:]) {
				t.Fatalf("invalid acknowledgment: %v", err)
			}
		}
	}
	send(line, nil, http.StatusForbidden)
	send(line, &x509.Certificate{Raw: []byte("different leaf")}, http.StatusForbidden)
	send(bytes.ReplaceAll(line, []byte(r.endpoint), []byte("11111111-1111-4111-8111-111111111111")), cert, http.StatusForbidden)
	send(make([]byte, events.MaxLine+1), cert, http.StatusRequestEntityTooLarge)
	send([]byte("{}\n"), cert, http.StatusBadRequest)
	send(line, cert, http.StatusOK)
	send(bytes.Replace(line, []byte("\"pid\":42"), []byte("\"pid\":43"), 1), cert, http.StatusConflict)
	if err := r.dir.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pending), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	r = open()
	send(line, cert, http.StatusOK)
	names, err := os.ReadDir(dir)
	if err != nil || len(names) != 1 || r.count != 1 {
		t.Fatalf("unexpected store state: %d directory entries, %d committed, %v", len(names), r.count, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, names[0].Name()))
	if err != nil || !bytes.Equal(data, line) {
		t.Fatalf("stored bytes differ: %v", err)
	}
	r.count = maxRecords
	send(bytes.ReplaceAll(line, []byte(event.EventID), []byte("11111111-1111-4111-8111-111111111111")), cert, http.StatusTooManyRequests)
	send(line, cert, http.StatusOK)
}
