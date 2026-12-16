//go:build linux

package spool

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const committedID = "1f7d4b67-091d-4026-a4fc-d481230b45ae"
const interruptedID = "1f7d4b67-091d-4026-a4fc-d481230b45af"

func TestCrashRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	var key [32]byte
	limits := Limits{Records: 2, Bytes: 8192, Age: time.Hour}
	if path := os.Getenv("HELIOS_TEST_SPOOL_CHILD"); path != "" {
		s, err := Open(path, key[:], limits)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Append(fixture(t, committedID), now); err != nil {
			t.Fatal(err)
		}
		partial := ".pending-0000001000000000000-" + interruptedID + ".evt"
		if err := os.WriteFile(filepath.Join(path, partial), []byte("interrupted ciphertext"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stdout.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		t.Fatal("parent did not interrupt fixture")
	}
	dir := filepath.Join(t.TempDir(), "queue")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestCrashRecovery$")
	child.Env = append(os.Environ(), "HELIOS_TEST_SPOOL_CHILD="+dir)
	witness, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	var marker [1]byte
	count, readErr := witness.Read(marker[:])
	killErr := child.Process.Kill()
	waitErr := child.Wait()
	var exit *exec.ExitError
	if count != 1 || marker[0] != 1 || readErr != nil || killErr != nil ||
		!errors.As(waitErr, &exit) || exit.ProcessState.ExitCode() != -1 {
		t.Fatalf("child did not crash at checkpoint: %v, %v, %v", readErr, killErr, waitErr)
	}
	s, err := Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Recovered != 1 || len(s.entries) != 1 || s.entries[committedID].name == "" {
		t.Fatalf("unexpected restart inventory: recovered=%d entries=%d", s.Recovered, len(s.entries))
	}
	if err := s.Append(fixture(t, interruptedID), now); err != nil {
		t.Fatal(err)
	}
}

func TestDiskFullRecovery(t *testing.T) {
	root := os.Getenv("HELIOS_TEST_TINY_TMPFS")
	if root == "" {
		t.Skip("requires an isolated tmpfs of at most 256 KiB")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.TMPFS_MAGIC || fs.Blocks == 0 || fs.Bsize <= 0 ||
		fs.Blocks > uint64(256<<10)/uint64(fs.Bsize) {
		t.Fatal("filesystem is outside test size limits")
	}
	dir, err := os.MkdirTemp(root, "queue-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	now := time.Unix(1000, 0)
	var key [32]byte
	limits := Limits{Records: 2, Bytes: 8192, Age: time.Hour}
	s, err := Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if s != nil {
			s.Close()
		}
	}()
	if err := s.Append(fixture(t, committedID), now); err != nil {
		t.Fatal(err)
	}

	fill, err := os.CreateTemp(root, "fill-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(fill.Name())
	block := make([]byte, 4096)
	for written := 0; written <= 256<<10; written += len(block) {
		_, err = fill.Write(block)
		if err != nil {
			break
		}
	}
	if closeErr := fill.Close(); !errors.Is(err, unix.ENOSPC) || closeErr != nil {
		t.Fatalf("fixture did not reach ENOSPC: %v %v", err, closeErr)
	}
	if err := s.Append(fixture(t, interruptedID), now); !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("expected an OS disk-full error: %v", err)
	}
	if len(s.entries) != 1 || s.entries[committedID].name == "" {
		t.Fatal("failed append changed committed inventory")
	}
	if err := os.Remove(fill.Name()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	if s.Recovered != 0 || len(s.entries) != 1 || s.entries[committedID].name == "" {
		t.Fatal("disk-full return did not clean up the interrupted append")
	}
	if err := s.Append(fixture(t, interruptedID), now); err != nil {
		t.Fatal(err)
	}
	if count, err := s.SendPending(now, func([]byte) error { return nil }); err != nil || count != 2 {
		t.Fatalf("retry failed to deliver both records: %d %v", count, err)
	}
}
