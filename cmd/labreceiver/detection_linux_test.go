//go:build linux

package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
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
