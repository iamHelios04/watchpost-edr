package labrelease

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCatalogueWithdrawalPersistsAcrossDeniedActivation(t *testing.T) {
	keypair := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, private
	}
	operator, key := keypair()
	signerA, a := keypair()
	signerB, b := keypair()
	rollback, rollbackKey := keypair()
	now := time.Unix(6000, 0)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	first := bundle(t, a, "first", 1, now.Add(time.Hour))
	second := bundle(t, b, "second", 2, now.Add(time.Hour))
	entry := func(directory, id string, sequence uint64, signer ed25519.PublicKey) CatalogueEntry {
		t.Helper()
		manifest, err := os.ReadFile(filepath.Join(directory, "release.json"))
		if err != nil {
			t.Fatal(err)
		}
		return CatalogueEntry{Release: id, Sequence: sequence,
			ManifestSHA256: fmt.Sprintf("%x", sha256.Sum256(manifest)), Signer: signer}
	}
	one, two := entry(first, "first", 1, signerA), entry(second, "second", 2, signerB)
	policy := Catalogue{Audience: audience, Revision: 1, NotBefore: now.Unix() - 1, Expires: now.Unix() + 60,
		RollbackKey: rollback, Entries: []CatalogueEntry{one, two}}
	initial := signed(t, key, catalogueDomain, policy)
	open := func(raw []byte) *Installer {
		t.Helper()
		i, err := OpenCatalogued(root, operator, raw, 1, now)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = i.Close() })
		return i
	}
	i := open(initial)
	if err := i.Install(first, now); err != nil {
		t.Fatal(err)
	}
	if err := i.Close(); err != nil {
		t.Fatal(err)
	}
	policy.Revision++
	policy.Entries = []CatalogueEntry{two}
	newer := signed(t, key, catalogueDomain, policy)
	i = open(newer)
	if _, err := i.VerifyActive(now); err == nil {
		t.Fatal("withdrawn release retained authorization")
	}
	if err := i.Close(); err != nil {
		t.Fatal(err)
	}
	for _, legacy := range []bool{false, true} {
		var old *Installer
		var err error
		if legacy {
			old, err = Open(root, operator)
		} else {
			old, err = OpenCatalogued(root, operator, initial, 1, now)
		}
		if err == nil {
			old.Close()
			t.Fatal("catalogue withdrawal was bypassed")
		}
	}
	i = open(newer)
	if err := i.Install(second, now); err != nil {
		t.Fatal(err)
	}
	request := Rollback{Audience: audience, From: "second", To: "first", Sequence: 3, Expires: now.Unix() + 30}
	if err := i.Rollback(signed(t, rollbackKey, rollbackDomain, request), now); err == nil {
		t.Fatal("rollback authorized a release missing from the active catalogue")
	}
	if _, err := i.VerifyActive(time.Unix(policy.Expires, 0)); err == nil {
		t.Fatal("catalogue expiry did not stop activation")
	}
}
