package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/labconfig"
)

func TestSignedConfigPipesAndRollback(t *testing.T) {
	now := time.Unix(1500, 0)
	endpoint := "1f7d4b67-091d-4026-a4fc-d481230b45ad"
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	settings := labconfig.Settings{
		Version: 1, Endpoint: endpoint, Audience: "linux/amd64", Sequence: 15,
		NotBefore: 1400, Expires: 1511, DurationSeconds: 6, RingBytes: 4096,
		IPC: "lab-ipc",
	}
	body, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(priv, append([]byte("HELIOS lab collector config v1\x00"), body...))
	envelope, err := json.Marshal(labconfig.Envelope{Payload: body, Signature: signature})
	if err != nil {
		t.Fatal(err)
	}
	readPipe := func(b []byte) int {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(b); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Dup(int(r.Fd()))
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		return fd
	}
	run := func(data []byte, min uint64, when time.Time) error {
		cfg, deadline, err := signedConfig(readPipe(data), readPipe(pub), endpoint, min, when, "", 0, false)
		if err == nil && (cfg.IPCCgroup != "lab-ipc" || !deadline.Equal(now.Add(6*time.Second))) {
			t.Fatalf("incorrect scope or deadline: %+v %v", cfg, deadline)
		}
		return err
	}
	if err := run(envelope, 15, now); err != nil {
		t.Fatal(err)
	}
	if err := run(envelope, 16, now); err == nil {
		t.Fatal("rollback accepted")
	}
	if err := run(envelope, 15, now.Add(time.Minute)); err == nil {
		t.Fatal("expired signature accepted")
	}
	signature[0] ^= 1
	envelope, _ = json.Marshal(labconfig.Envelope{Payload: body, Signature: signature})
	if err := run(envelope, 15, now); err == nil {
		t.Fatal("bad signature accepted")
	}
}
