//go:build linux && amd64

package main

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPipeWrite(t *testing.T) {
	var fd [2]int
	if err := unix.Pipe2(fd[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd[1])
	defer func() {
		if fd[0] >= 0 {
			unix.Close(fd[0])
		}
	}()
	if _, err := unix.FcntlInt(uintptr(fd[1]), unix.F_SETPIPE_SZ, 4096); err != nil {
		t.Fatal(err)
	}
	if err := pipeWrite(fd[1], bytes.Repeat([]byte{1}, 4096), time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := pipeWrite(fd[1], []byte{2}, time.Now().Add(20*time.Millisecond)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("full pipe returned %v", err)
	}
	signal.Ignore(unix.SIGPIPE)
	defer signal.Reset(unix.SIGPIPE)
	if err := unix.Close(fd[0]); err != nil {
		t.Fatal(err)
	}
	fd[0] = -1
	if err := pipeWrite(fd[1], []byte{3}, time.Now().Add(time.Second)); !errors.Is(err, unix.EPIPE) {
		t.Fatalf("broken pipe returned %v", err)
	}
}
