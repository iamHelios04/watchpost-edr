package labconfig

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPersistentConfigFloor(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	settings := Settings{Version: 1, Endpoint: "1f7d4b67-091d-4026-a4fc-d481230b45ad", Audience: "linux/amd64", Sequence: 8, NotBefore: 100, Expires: 300, DurationSeconds: 10, RingBytes: 4096}
	attempt := func(at int64, allowed bool) {
		t.Helper()
		payload, err := json.Marshal(settings)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(Envelope{Payload: payload, Signature: ed25519.Sign(key, append([]byte(domain), payload...))})
		if err != nil {
			t.Fatal(err)
		}
		_, err = VerifyAndRemember(path, raw, pub, settings.Endpoint, settings.Audience, 1, time.Unix(at, 0))
		if (err == nil) != allowed {
			t.Fatalf("sequence %d time %d allowed=%t err=%v", settings.Sequence, at, allowed, err)
		}
	}
	attempt(155, true)
	attempt(156, true)
	settings.Details = true
	attempt(157, false)
	settings.Sequence = 7
	attempt(160, false)
	settings.Sequence = 9
	attempt(150, false)
	if err := os.WriteFile(filepath.Join(path, ".config-floor.pending"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	attempt(160, true)
	settings.Sequence = 8
	attempt(170, false)
	settings.Sequence = 10
	if err := os.Chmod(path, 0755); err != nil {
		t.Fatal(err)
	}
	attempt(170, false)
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, "config-floor.json")
	if err := os.WriteFile(file, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	attempt(170, false)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", file); err != nil {
		t.Fatal(err)
	}
	attempt(170, false)
}
