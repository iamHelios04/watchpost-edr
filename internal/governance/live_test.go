package governance

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"helios.local/edr/schema/events"
)

func TestBundleTrust(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := Bundle{Version: "WP-BUNDLE-1", Revision: 5, From: 10, Until: 30}
	check := func(now int64, floor uint64, alter bool, want bool) {
		t.Helper()
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(key, raw)
		if alter {
			sig[0] ^= 1
		}
		_, _, err = VerifyBundle(raw, sig, pub, floor, time.Unix(now, 0))
		if (err == nil) != want {
			t.Fatalf("now %d floor %d: %v", now, floor, err)
		}
	}
	check(10, 5, false, true)
	check(15, 6, false, false)
	check(30, 5, false, false)
	check(15, 5, true, false)
	b.Registry.Authorities = []Authority{{Key: hex.EncodeToString(pub)}}
	check(15, 5, false, false)
}

func TestObjectPolicy(t *testing.T) {
	major, minor := uint32(8), uint32(1)
	task := Task{Files: []File{{8, 1, "333", "read"}}}
	e := events.Event{FileActivity: &events.FileActivity{Major: &major, Minor: &minor, Inode: "333"}}
	for action, want := range map[string]string{"readv": "within_declared_scope", "iter_write": "outside_declared_scope", "unlink": "unknown"} {
		e.Action = action
		if got := verdict(task, e); got != want {
			t.Errorf("%s: %s", action, got)
		}
	}
	if verdict(task, events.Event{SocketActivity: &events.SocketActivity{}}) != "unknown" {
		t.Fatal("missing peer attributed")
	}
}
