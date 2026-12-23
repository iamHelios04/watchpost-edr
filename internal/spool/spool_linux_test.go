//go:build linux

package spool

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"helios.local/edr/schema/events"
)

func fixture(t *testing.T, id string) []byte {
	t.Helper()
	e := events.Event{
		SchemaVersion: events.Version, EventID: id, SessionID: "1f7d4b67-091d-4026-a4fc-d481230b45ac",
		Category: "process", Type: "process.exec", Action: "exec", Outcome: "success", Source: events.ExecSource,
		SensorVersion: "synthetic", ObservedAt: "2026-12-15T12:00:00Z",
		Host:        events.Host{OS: "linux", Arch: "amd64", EndpointID: "1f7d4b67-091d-4026-a4fc-d481230b45ad"},
		Process:     events.Process{PID: 1},
		Time:        events.CaptureTime{Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only", MonotonicNS: "1"},
		Extensions:  events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
		FieldStatus: map[string]string{"process.ppid": "unsupported", "process.entity_id": "redacted", "process.name": "redacted", "process.exec_filename": "redacted", "user.uid": "redacted", "user.gid": "redacted"},
	}
	b, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEncryptedRestartReplayAndAcknowledgment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	key[0] = 9
	now := time.Unix(1000, 0)
	limits := Limits{Records: 1, Bytes: 8192, Age: time.Hour}
	id := "1f7d4b67-091d-4026-a4fc-d481230b45ae"
	line := fixture(t, id)
	s, err := Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := Open(dir, key[:], limits); err == nil {
		second.Close()
		t.Fatal("directory lock permitted concurrent open")
	}
	if err := s.Append(line, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(line, now); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(fixture(t, "1f7d4b67-091d-4026-a4fc-d481230b45af"), now); !errors.Is(err, ErrFull) {
		t.Fatalf("expected quota error: %v", err)
	}
	name := s.entries[id].name
	ciphertext, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || bytes.Contains(ciphertext, []byte("synthetic")) {
		t.Fatalf("plaintext exposure or read error: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, pendingPrefix+name), []byte("incomplete"), 0600); err != nil {
		t.Fatal(err)
	}
	wrong := key
	wrong[1] = 1
	if corrupt, err := Open(dir, wrong[:], limits); err == nil {
		corrupt.Close()
		t.Fatal("wrong key accepted")
	}
	s, err = Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Recovered != 1 {
		t.Fatal("incomplete write not recovered")
	}
	deliveries := 0
	if err := s.Replay(now, func(got []byte) error {
		deliveries++
		if !bytes.Equal(got, line) {
			t.Fatal("changed event or identity")
		}
		return nil
	}); err != nil || deliveries != 1 {
		t.Fatalf("replay %d: %v", deliveries, err)
	}
	if err := s.Replay(now.Add(time.Hour), func([]byte) error { return nil }); !errors.Is(err, ErrExpired) {
		t.Fatalf("replay expiry: %v", err)
	}
	mock := errors.New("peer did not acknowledge")
	if n, err := s.SendPending(now, func([]byte) error { return mock }); n != 0 || !errors.Is(err, mock) || len(s.entries) != 1 {
		t.Fatalf("failed receipt lost pending item: %d %v", n, err)
	}
	mismatch := bytes.Replace(line, []byte(`"pid":1`), []byte(`"pid":2`), 1)
	if bytes.Equal(mismatch, line) {
		t.Fatal("fixture did not change the payload")
	}
	if err := s.AckExact(id, mismatch); err == nil || s.Usage().Records != 1 {
		t.Fatal("a different payload retired the accepted event ID")
	}
	if err := s.AckExact(id, line); err != nil {
		t.Fatal(err)
	}
	if err := s.AckExact(id, line); err == nil {
		t.Fatal("missing record falsely confirmed retirement")
	}
	if len(s.entries) != 0 || s.used != 0 {
		t.Fatal("acknowledgment did not release quota")
	}
}

func TestSendPendingStopsWhenNextRecordExpires(t *testing.T) {
	var key [32]byte
	now := time.Unix(1000, 0)
	limits := Limits{Records: 2, Bytes: 8192, Age: time.Second}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	first := "1f7d4b67-091d-4026-a4fc-d481230b45ae"
	second := "1f7d4b67-091d-4026-a4fc-d481230b45af"
	for _, id := range []string{first, second} {
		if err := s.Append(fixture(t, id), now); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.SendPending(now, func([]byte) error {
		time.Sleep(limits.Age)
		return nil
	})
	if n != 1 || !errors.Is(err, ErrExpired) || len(s.entries) != 1 {
		t.Fatalf("expired record was eligible for delivery: %d %v", n, err)
	}
}

func TestCorruptCiphertextPreventsReplayAndRotation(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old, next := [32]byte{1}, [32]byte{2}
	now := time.Unix(1000, 0)
	limits := Limits{Records: 2, Bytes: 8192, Age: time.Hour}
	s, err := Open(dir, old[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{committedID, interruptedID} {
		if err := s.Append(fixture(t, id), now); err != nil {
			t.Fatal(err)
		}
	}
	first := filepath.Join(dir, s.entries[committedID].name)
	second := filepath.Join(dir, s.entries[interruptedID].name)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	damaged, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	damaged[len(damaged)-1] ^= 1
	if err := os.WriteFile(second, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	if bad, err := Open(dir, old[:], limits); err == nil {
		bad.Close()
		t.Fatal("corrupted spool opened for replay")
	}
	if count, err := Rotate(context.Background(), dir, old[:], next[:], limits); err == nil || count != 0 {
		t.Fatalf("rotation accepted a corrupt inventory: %d, %v", count, err)
	}
	after, err := os.ReadFile(first)
	if err != nil || !bytes.Equal(ciphertext, after) {
		t.Fatalf("failed rotation modified an unrelated record: %v", err)
	}
}

func TestHeadOrderingAfterReopenAndOutOfOrderAcknowledgment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	limits := Limits{Records: 3, Bytes: 16384, Age: time.Hour}
	ids := []string{"dbb7d79b-bc66-4594-8478-200ea25fac09", "a63b38ff-219e-46cb-b3c7-18954d9cf625", "32008dbf-08f7-4b92-b10e-b783513a8ddf"}
	now := time.Now().Add(-time.Minute)
	store, err := Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{2, 0, 1} {
		if err := store.Append(fixture(t, ids[index]), now.Add(time.Duration(index)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Ack(ids[1]); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 2} {
		id, line, err := store.Head()
		if id != ids[i] || err != nil || !bytes.Equal(line, fixture(t, id)) {
			t.Fatalf("incorrect backlog order: %q, %v", id, err)
		}
		if err := store.Ack(id); err != nil {
			t.Fatal(err)
		}
	}
	if id, line, err := store.Head(); id != "" || line != nil || err != nil || store.Usage() != (Usage{}) {
		t.Fatalf("queue retained a stale entry: %q, %v", id, err)
	}
}
