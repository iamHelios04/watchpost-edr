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

func TestAuthorityRotation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	gen := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	root, operator := gen()
	first, k1 := gen()
	second, k2 := gen()
	const endpoint = "1f7d4b67-091d-4026-a4fc-d481230b45ad"
	const audience = "linux/amd64"
	now := time.Unix(150, 0)
	sign := func(value any, key ed25519.PrivateKey, prefix string) []byte {
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(Envelope{Payload: body, Signature: ed25519.Sign(key, append([]byte(prefix), body...))})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	a := Authority{Version: 1, Endpoint: endpoint, Audience: audience, Revision: 2, Minimum: 10, Maximum: 20, NotBefore: 100, Expires: 500, Signer: first}
	install := func(allowed bool) {
		t.Helper()
		err := InstallAuthority(dir, sign(a, operator, authorityDomain), root, endpoint, audience, now)
		if (err == nil) != allowed {
			t.Fatalf("revision %d allowed %v err %v", a.Revision, allowed, err)
		}
	}
	cfg := Settings{Version: 1, Endpoint: endpoint, Audience: audience, Sequence: 11, NotBefore: 120, Expires: 300, DurationSeconds: 10, RingBytes: 4096}
	attempt := func(key ed25519.PrivateKey, revision uint64, allowed bool) {
		t.Helper()
		_, err := VerifySession(dir, sign(cfg, key, domain), root, endpoint, audience, 1, revision, now)
		if (err == nil) != allowed {
			t.Fatalf("sequence %d revision %d allowed %v err %v", cfg.Sequence, revision, allowed, err)
		}
	}
	attempt(operator, 1, false)
	a.Signer = root
	install(false)
	a.Signer = first
	install(true)
	install(true)
	attempt(operator, 0, false)
	attempt(k1, 3, false)
	attempt(k2, 2, false)
	cfg.Sequence = 9
	attempt(k1, 2, false)
	cfg.Sequence = 21
	attempt(k1, 2, false)
	cfg.Sequence = 11
	cfg.Expires = 501
	attempt(k1, 2, false)
	cfg.Expires = 300
	attempt(k1, 2, true)
	a.Signer = second
	install(false)
	a.Revision = 1
	install(false)
	a.Revision = 3
	a.Minimum = 12
	if err := os.WriteFile(filepath.Join(dir, ".config-floor.pending"), []byte("unfinished"), 0600); err != nil {
		t.Fatal(err)
	}
	attempt(k2, 2, false)
	install(true)
	attempt(k2, 3, false)
	cfg.Sequence = 12
	attempt(k1, 0, false)
	attempt(k2, 3, true)
	a.Revision = 4
	a.Signer = nil
	install(true)
	attempt(k2, 0, false)
	attempt(operator, 0, false)
	a.Revision = 3
	a.Signer = second
	install(false)
	a.Revision = 5
	a.Minimum = 1
	install(false)
	a.Minimum = 13
	now = time.Unix(501, 0)
	install(false)
	a.Expires = 800
	a.NotBefore = 500
	install(true)
	cfg.Sequence = 13
	cfg.NotBefore = 500
	cfg.Expires = 700
	attempt(k2, 5, true)
	now = time.Unix(500, 0)
	attempt(k2, 5, false)
	if err := InstallAuthority(dir, sign(a, k1, authorityDomain), first, endpoint, audience, time.Unix(505, 0)); err == nil {
		t.Fatal("substituted root accepted")
	}
}
