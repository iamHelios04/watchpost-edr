//go:build linux

package spool

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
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
	kind := int64(unix.TMPFS_MAGIC)
	budget := 256 << 10
	if ext := os.Getenv("HELIOS_TEST_TINY_EXT4"); ext != "" {
		if root != "" {
			t.Fatal("select exactly one isolated disk-full target")
		}
		var mount, parent, system unix.Stat_t
		root = filepath.Clean(ext)
		if !filepath.IsAbs(root) || unix.Stat(root, &mount) != nil ||
			unix.Stat(filepath.Dir(root), &parent) != nil || unix.Stat("/", &system) != nil ||
			mount.Dev == parent.Dev || mount.Dev == system.Dev {
			t.Fatal("persistent disk-full target must be a separate mounted filesystem")
		}
		kind, budget = 0xef53, 16<<20
	}
	if root == "" {
		t.Skip("requires an explicitly selected isolated tiny filesystem")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(root, &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != kind || fs.Blocks == 0 || fs.Bsize <= 0 ||
		fs.Blocks > uint64(budget)/uint64(fs.Bsize) {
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
	for written := 0; written <= budget; written += len(block) {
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

// TestGuestSpoolCheckpoint is driven by an external controller. The test
// never stops the machine. Its printed marker precedes the interruption.
func TestGuestSpoolCheckpoint(t *testing.T) {
	path, mode := os.Getenv("HELIOS_GUEST_SPOOL"), os.Getenv("HELIOS_GUEST_MODE")
	if path == "" && mode == "" {
		t.Skip("requires an explicitly selected disposable guest directory")
	}
	phase := os.Getenv("HELIOS_GUEST_PHASE")
	if path == "" || (mode != "arm" && mode != "recover") ||
		(phase != "after-file-sync" && phase != "after-rename" && phase != "after-directory-sync") {
		t.Fatal("invalid guest checkpoint parameters")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil || fs.Type != 0xef53 {
		t.Fatalf("checkpoint requires an ext filesystem: %v", err)
	}
	now := time.Unix(1000, 0)
	var key [32]byte // fixture data only
	queue, err := Open(path, key[:], Limits{Records: 2, Bytes: 8192, Age: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	first, second := fixture(t, committedID), fixture(t, interruptedID)
	if mode == "arm" {
		if len(queue.entries) != 0 || queue.Recovered != 0 {
			t.Fatal("arming requires a new empty directory")
		}
		if err := queue.Append(first, now); err != nil {
			t.Fatal(err)
		}
		err := queue.append(second, now, func(current string) {
			if current == phase {
				fmt.Printf("HELIOS_CHECKPOINT %s\n", current)
				time.Sleep(45 * time.Second)
			}
		})
		t.Fatalf("external controller did not interrupt checkpoint: %v", err)
	}
	if !hasFixture(queue, committedID) {
		t.Fatal("durably acknowledged record is missing")
	}
	present := hasFixture(queue, interruptedID)
	if (phase == "after-file-sync" && present) || (phase == "after-directory-sync" && !present) {
		t.Fatal("recovered state contradicts the durability checkpoint")
	}
	if err := queue.Append(second, now); err != nil {
		t.Fatal(err)
	}
	if count, err := queue.SendPending(now, func([]byte) error { return nil }); count != 2 || err != nil {
		t.Fatalf("expected exactly two authenticated deliveries after retry: %d %v", count, err)
	}
	t.Logf("recovery verified for %s, second previously committed=%t", phase, present)
}

func hasFixture(queue *Spool, id string) bool {
	_, ok := queue.entries[id]
	return ok
}

func TestRotationResumesAfterProcessCrash(t *testing.T) {
	now := time.Unix(1000, 0)
	old, next := [32]byte{1}, [32]byte{2}
	limits := Limits{Records: 2, Bytes: 8192, Age: time.Hour}
	if dir := os.Getenv("HELIOS_TEST_ROTATION_CHILD"); dir != "" {
		_, err := rotate(context.Background(), dir, old[:], next[:], limits, func(phase string) {
			if phase == "after-directory-sync" {
				fmt.Println("rotated-one")
				time.Sleep(5 * time.Second)
			}
		})
		t.Fatalf("parent did not interrupt rotation: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "queue")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir, old[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{committedID, interruptedID} {
		if err := s.Append(fixture(t, id), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestRotationResumesAfterProcessCrash$")
	child.Env = append(os.Environ(), "HELIOS_TEST_ROTATION_CHILD="+dir)
	pipe, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	marker, readErr := bufio.NewReader(pipe).ReadString('\n')
	killErr := child.Process.Kill()
	waitErr := child.Wait()
	var exit *exec.ExitError
	if marker != "rotated-one\n" || readErr != nil || killErr != nil ||
		!errors.As(waitErr, &exit) || exit.ProcessState.ExitCode() != -1 {
		t.Fatalf("rotation child did not crash at checkpoint: %q, %v, %v, %v", marker, readErr, killErr, waitErr)
	}
	for _, key := range [][32]byte{old, next} {
		if partial, err := Open(dir, key[:], limits); err == nil {
			partial.Close()
			t.Fatal("mixed-key spool opened in single-key mode")
		}
	}
	wrong := [32]byte{3}
	if count, err := Rotate(context.Background(), dir, wrong[:], next[:], limits); err == nil || count != 0 {
		t.Fatal("wrong previous key accepted")
	}
	if count, err := Rotate(context.Background(), dir, old[:], next[:], limits); err != nil || count != 1 {
		t.Fatalf("rotation did not resume remaining record: %d, %v", count, err)
	}
	if count, err := Rotate(context.Background(), dir, old[:], next[:], limits); err != nil || count != 0 {
		t.Fatalf("completed rotation is not idempotent: %d, %v", count, err)
	}
	s, err = Open(dir, next[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	expected := [][]byte{fixture(t, committedID), fixture(t, interruptedID)}
	if err := s.Replay(now, func(line []byte) error {
		if len(expected) == 0 || !bytes.Equal(line, expected[0]) {
			return errors.New("unexpected event or ordering after rotation")
		}
		expected = expected[1:]
		return nil
	}); err != nil || len(expected) != 0 {
		t.Fatalf("rotated events did not replay exactly: %v", err)
	}
	if err := s.Replay(now.Add(limits.Age), func([]byte) error { return nil }); !errors.Is(err, ErrExpired) {
		t.Fatalf("rotation reset existing record age: %v", err)
	}
}

// A closed sync descriptor models a failed directory barrier while leaving
// the underlying file operations and lock available to the test.
func TestFailedDirectorySyncBlocksReplay(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "queue")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	limits := Limits{Records: 2, Bytes: 8192, Age: time.Hour}
	s, err := Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	good := s.dir
	unavailable, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := unavailable.Close(); err != nil {
		t.Fatal(err)
	}
	failSync := func() { s.dir = unavailable }
	restoreSync := func() { s.dir = good }
	defer restoreSync()

	now := time.Now()
	line := fixture(t, committedID)
	failSync()
	if err := s.Append(line, now); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("expected failed directory sync after publishing: %v", err)
	}
	if s.Usage().Records != 1 {
		t.Fatal("visible record missing from capacity accounting")
	}
	if id, data, err := s.Head(); !errors.Is(err, os.ErrClosed) || id != "" || data != nil {
		t.Fatalf("head available before directory sync: id=%q err=%v", id, err)
	}
	replayed := 0
	err = s.Replay(now, func([]byte) error {
		replayed++
		return nil
	})
	if !errors.Is(err, os.ErrClosed) || replayed != 0 {
		t.Fatalf("offline replay crossed failed sync: records=%d err=%v", replayed, err)
	}
	restoreSync()
	if id, data, err := s.Head(); err != nil || id != committedID || !bytes.Equal(data, line) {
		t.Fatalf("wrong record after directory sync recovered: id=%q err=%v", id, err)
	}
	failSync()
	if err := s.AckExact(committedID, line); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retirement did not report failed directory sync: %v", err)
	}
	if _, _, err := s.Head(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("retirement appeared settled before directory sync: %v", err)
	}
	restoreSync()
	if id, data, err := s.Head(); err != nil || id != "" || data != nil {
		t.Fatalf("wrong queue state after retirement sync: id=%q err=%v", id, err)
	}
}
