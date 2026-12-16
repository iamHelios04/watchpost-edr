//go:build linux

package labrelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func signed(t *testing.T, key ed25519.PrivateKey, domain string, value any) []byte {
	t.Helper()
	payload, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Envelope{Payload: payload, Signature: ed25519.Sign(key, append([]byte(domain), payload...))})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func bundle(t *testing.T, key ed25519.PrivateKey, id string, version uint64, expiry time.Time) string {
	t.Helper()
	dir := t.TempDir()
	m := Manifest{Audience: audience, ID: id, Sequence: version, Expires: expiry.Unix(), Digests: make(map[string]string)}
	for _, name := range artifactNames {
		body := []byte(id + "-" + name)
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
		m.Digests[name] = fmt.Sprintf("%x", sha256.Sum256(body))
	}
	if err := os.WriteFile(filepath.Join(dir, "release.json"), signed(t, key, manifestDomain, m), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSignedActivationUpgradeAndRollback(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(5000, 0)
	target := filepath.Join(t.TempDir(), "lab")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	i, err := Open(target, pub)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { i.Close() }()
	if second, err := Open(target, pub); err == nil {
		second.Close()
		t.Fatal("concurrent writer acquired the installation root")
	}
	a := bundle(t, key, "one", 1, now.Add(time.Hour))
	b := bundle(t, key, "two", 2, now.Add(time.Hour))
	if err := i.Install(a, now); err != nil {
		t.Fatal(err)
	}
	// Emulate a crash after the staged release was renamed and before
	// the new activation state reached disk.
	published := filepath.Join(target, "release-two")
	if err := os.Mkdir(published, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{artifactNames[0], artifactNames[1], "release.json"} {
		data, err := os.ReadFile(filepath.Join(b, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(published, name), data, 0500); err != nil {
			t.Fatal(err)
		}
	}
	if state, err := i.Status(); err != nil || state.Active != "one" {
		t.Fatalf("uncommitted stage changed activation: %+v %v", state, err)
	}
	if err := i.Install(b, now); err != nil {
		t.Fatal(err)
	}
	if err := i.Install(a, now); err == nil {
		t.Fatal("older manifest accepted as upgrade")
	}
	changed := bundle(t, key, "tampered", 3, now.Add(time.Hour))
	if err := os.WriteFile(filepath.Join(changed, "helios-agent"), []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := i.Install(changed, now); err == nil {
		t.Fatal("tampered artifact activated")
	}
	symlink := bundle(t, key, "symlink", 3, now.Add(time.Hour))
	linked := filepath.Join(symlink, "helios-agent")
	moved := filepath.Join(symlink, "relocated")
	if err := os.Rename(linked, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, linked); err != nil {
		t.Fatal(err)
	}
	if err := i.Install(symlink, now); err == nil {
		t.Fatal("symlink accepted in place of an artifact")
	}
	stale := bundle(t, key, "stale", 3, now)
	if err := i.Install(stale, now); err == nil {
		t.Fatal("expired artifact activated")
	}
	partial := bundle(t, key, "interrupted", 3, now.Add(time.Hour))
	if err := os.Mkdir(filepath.Join(target, "release-interrupted"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := i.Install(partial, now); err == nil {
		t.Fatal("incomplete stage was accepted")
	}
	if s, err := i.VerifyActive(now); err != nil || s.Active != "two" || s.HighWater != 2 {
		t.Fatalf("failed install changed active state: %+v %v", s, err)
	}
	if err := i.Close(); err != nil {
		t.Fatal(err)
	}
	i, err = Open(target, pub)
	if err != nil {
		t.Fatal(err)
	}
	ticket := Rollback{Audience: audience, From: "two", To: "one", Sequence: 4, Expires: now.Add(time.Minute).Unix()}
	if err := i.Rollback(signed(t, key, manifestDomain, ticket), now); err == nil {
		t.Fatal("wrong signature domain accepted")
	}
	encoded := signed(t, key, rollbackDomain, ticket)
	if err := i.Rollback(encoded, now); err != nil {
		t.Fatal(err)
	}
	if err := i.Rollback(encoded, now); err == nil {
		t.Fatal("rollback replay accepted")
	}
	if s, err := i.VerifyActive(now); err != nil || s.Active != "one" || s.HighWater != 4 {
		t.Fatalf("bad rollback: %+v %v", s, err)
	}
}
