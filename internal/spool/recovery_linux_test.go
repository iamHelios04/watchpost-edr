package spool

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOfflineSalvage(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	for _, d := range []string{src, dst} {
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	key := make([]byte, 32)
	limits := Limits{Records: 4, Bytes: 16384, Age: time.Hour}
	s, err := Open(src, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	ids := []string{"1f7d4b67-091d-4026-a4fc-d481230b45ae", "1f7d4b67-091d-4026-a4fc-d481230b45af", "1f7d4b67-091d-4026-a4fc-d481230b45a0"}
	for i, id := range ids {
		if err := s.Append(fixture(t, id), now.Add(-time.Duration(i/2)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	bad := filepath.Join(src, s.entries[ids[1]].name)
	if _, err := Recover(context.Background(), src, dst, key, limits); err == nil {
		t.Fatal("recovery while active")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	broken, err := os.ReadFile(bad)
	if err != nil {
		t.Fatal(err)
	}
	broken[30] ^= 1
	if err := os.WriteFile(bad, broken, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, pendingPrefix+"interrupted"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bad, filepath.Join(src, "unexpected")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Recover(ctx, src, dst, key, limits); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Recover(context.Background(), src, src, key, limits); err == nil {
		t.Fatal("same destination")
	}
	r, err := Recover(context.Background(), src, dst, key, limits)
	if !errors.Is(err, ErrPartialRecovery) || r != (Recovery{Scanned: 5, Copied: 1, Rejected: 2, Expired: 1, Staging: 1}) {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := Recover(context.Background(), src, dst, key, limits); err == nil {
		t.Fatal("nonempty destination accepted")
	}
	if current, err := os.ReadFile(bad); err != nil || !bytes.Equal(current, broken) {
		t.Fatal("source changed")
	}
	if files, err := os.ReadDir(src); err != nil || len(files) != 5 {
		t.Fatal("source entries removed")
	}
	restored, err := Open(dst, key, limits)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	id, line, err := restored.Head()
	if err != nil || id != ids[0] || !bytes.Equal(line, fixture(t, id)) || !restored.entries[id].when.Equal(now) {
		t.Fatal("recovery changed event or age")
	}
}
