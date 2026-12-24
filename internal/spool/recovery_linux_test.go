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

func TestResumeRecoveryRequiresExactAuthenticatedSubset(t *testing.T) {
	const first = "1f7d4b67-091d-4026-a4fc-d481230b45ae"
	const second = "1f7d4b67-091d-4026-a4fc-d481230b45af"
	original := fixture(t, first)
	at := time.Now().Add(-time.Minute).Round(0)
	limits := Limits{Records: 4, Bytes: 16384, Age: time.Hour}
	var key [32]byte
	openEmpty := func() (string, *Spool) {
		t.Helper()
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		store, err := Open(dir, key[:], limits)
		if err != nil {
			t.Fatal(err)
		}
		return dir, store
	}
	src, source := openEmpty()
	if err := source.Append(original, at); err != nil {
		t.Fatal(err)
	}
	if err := source.Append(fixture(t, second), at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	stage := pendingPrefix + source.entries[second].name
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label string
		line  []byte
		stamp time.Time
		pass  bool
	}{
		{"exact copy", original, at, true},
		{"different age", original, at.Add(-time.Second), false},
		{"different authenticated payload", bytes.Replace(original, []byte(`"pid":1`), []byte(`"pid":2`), 1), at, false},
		{"unrelated event", fixture(t, "1f7d4b67-091d-4026-a4fc-d481230b45a0"), at, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dst, destination := openEmpty()
			if err := destination.Append(tc.line, tc.stamp); err != nil {
				t.Fatal(err)
			}
			if err := destination.Close(); err != nil {
				t.Fatal(err)
			}
			stagePath := filepath.Join(dst, stage)
			if err := os.WriteFile(stagePath, []byte("interrupted write"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Recover(context.Background(), src, dst, key[:], limits); err == nil {
				t.Fatal("ordinary recovery changed a nonempty destination")
			}
			r, err := ResumeRecovery(context.Background(), src, dst, key[:], limits)
			if !tc.pass {
				if err == nil || r.Complete || r.Copied != 0 {
					t.Fatalf("unrelated destination received copies: %+v, %v", r, err)
				}
				entries, readErr := os.ReadDir(dst)
				if readErr != nil || len(entries) != 2 {
					t.Fatalf("refused destination changed: %v, %v", entries, readErr)
				}
				if _, err := os.Stat(stagePath); err != nil {
					t.Fatal("staging evidence removed from refused destination", err)
				}
				return
			}
			if want := (Recovery{Scanned: 2, Copied: 1, AlreadyCopied: 1, Complete: true}); err != nil || r != want {
				t.Fatalf("resume = %+v, %v, want %+v", r, err, want)
			}
			if _, err := os.Stat(stagePath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("owned staging record was not cleared: %v", err)
			}
			retry, err := ResumeRecovery(context.Background(), src, dst, key[:], limits)
			if want := (Recovery{Scanned: 2, AlreadyCopied: 2, Complete: true}); err != nil || retry != want {
				t.Fatalf("repeat = %+v, %v, want %+v", retry, err, want)
			}
		})
	}
}
