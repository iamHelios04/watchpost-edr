//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"

	"net/http"
	"os"
	"path/filepath"
	"testing"

	"helios.local/edr/internal/detection"
	"helios.local/edr/schema/events"
)

func TestEncryptedDetection(t *testing.T) {
	const tenant = "11111111-1111-4111-8111-111111111111"
	raw, err := os.ReadFile("../../schema/events/testdata/compat/additive-exec.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	e, err := events.ParseLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	e.SchemaVersion = "0.4"
	e.Process.ExecFilename = "/var/tmp/synthetic"
	delete(e.FieldStatus, "process.exec_filename")
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, tenant, e.Host.EndpointID)
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "key")
	if err = os.WriteFile(keyPath, key, 0600); err != nil {
		t.Fatal(err)
	}
	seal, err := storageCipher(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := openProtectedStore(dir, e.Host.EndpointID, tenant+"/"+e.Host.EndpointID, [32]byte{}, seal, false)
	if err != nil {
		t.Fatal(err)
	}
	name := e.Host.EndpointID + "-" + e.EventID
	if code := store.persist(name, line); code != http.StatusOK {
		t.Fatal(code)
	}
	var out bytes.Buffer
	scan := func() error { out.Reset(); return analyzeStore(root, keyPath, tenant, e.Host.EndpointID, &out) }
	if err := scan(); err == nil || out.Len() != 0 {
		t.Fatal("scanned active store")
	}
	if err = store.dir.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	ciphertext, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = scan(); err != nil {
		t.Fatal(err)
	}
	var report detection.Report
	if json.Unmarshal(out.Bytes(), &report) != nil || report.Tenant != tenant || len(report.Findings) != 1 || report.Findings[0].Evidence[0].EventID != e.EventID {
		t.Fatal("missing scoped finding")
	}
	t.Run("investigation audit required across output failures", func(t *testing.T) {
		audit := t.TempDir()
		if err := os.Chmod(audit, 0700); err != nil {
			t.Fatal(err)
		}
		options := caseOptions{root: root, key: keyPath, tenant: tenant, endpoint: e.Host.EndpointID, id: report.Findings[0].ID, format: "json", audit: audit}
		if err := options.open(io.Discard); err != nil {
			t.Fatal(err)
		}
		r, w := io.Pipe()
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
		if err := options.open(w); err == nil {
			t.Fatal("closed sink reported success")
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		names, err := os.ReadDir(audit)
		if err != nil || len(names) != 2 {
			t.Fatal("missing audit", err)
		}
		var failed int
		for _, name := range names {
			body, err := os.ReadFile(filepath.Join(audit, name.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(body, []byte(e.Process.ExecFilename)) {
				t.Fatal("event content in audit")
			}
			if bytes.Contains(body, []byte(`"phase":"failed"`)) {
				failed++
				if bytes.Contains(body, []byte(`"phase":"exported"`)) {
					t.Fatal("failed export marked successful")
				}
			}
		}
		if failed != 1 {
			t.Fatal("missing output failure receipt")
		}
		if err := os.Chmod(audit, 0755); err != nil {
			t.Fatal(err)
		}
		var denied bytes.Buffer
		if err := options.open(&denied); err == nil || denied.Len() != 0 {
			t.Fatal("exported with insecure audit")
		}
	})
	first := sha256.Sum256(out.Bytes())
	if err = scan(); err != nil || first != sha256.Sum256(out.Bytes()) {
		t.Fatal("non-reproducible scan", err)
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(after, ciphertext) {
		t.Fatal("source modified")
	}
	ciphertext[len(ciphertext)-1] ^= 1
	if err = os.WriteFile(p, ciphertext, 0600); err != nil {
		t.Fatal(err)
	}
	if err = scan(); err == nil || out.Len() != 0 {
		t.Fatal("published report from damaged evidence")
	}
}
