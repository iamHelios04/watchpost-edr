//go:build linux && amd64

package loader

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const tracepoint = "sched_process_exec"
const traceDir = "/sys/kernel/tracing/events/sched/" + tracepoint

// Read the same live tracepoint exposed to the loader. The library resolves its ID on attach.
func preflight(details bool) error {
	if err := hostNamespaces(); err != nil {
		return err
	}
	id, err := readSmall(traceDir+"/id", 128)
	if err != nil {
		return err
	}
	format, err := readSmall(traceDir+"/format", 8192)
	if err != nil {
		return err
	}
	return traceFormat(id, format, details)
}

func readSmall(path string, limit int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > limit {
		return "", errors.New("native metadata exceeds size limit")
	}
	return string(b), nil
}

func traceFormat(idText, format string, details bool) error {
	id, err := strconv.ParseUint(strings.TrimSpace(idText), 10, 32)
	if err != nil || id == 0 {
		return errors.New("invalid tracepoint ID")
	}
	var nameSeen, idSeen, filenameSeen, tailSeen bool
	for line := range strings.SplitSeq(format, "\n") {
		switch line = strings.TrimSpace(line); {
		case strings.HasPrefix(line, "name:"):
			if nameSeen || strings.TrimSpace(strings.TrimPrefix(line, "name:")) != tracepoint {
				return errors.New("conflicting tracepoint name")
			}
			nameSeen = true
		case strings.HasPrefix(line, "ID:"):
			got, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "ID:")), 10, 32)
			if idSeen || err != nil || got != id {
				return errors.New("conflicting tracepoint ID")
			}
			idSeen = true
		case details && strings.HasPrefix(line, "field:"):
			columns := strings.Split(line, ";")
			if len(columns) < 4 {
				return errors.New("malformed tracepoint field")
			}
			field := strings.Fields(strings.TrimPrefix(columns[0], "field:"))
			if len(field) < 2 {
				return errors.New("malformed tracepoint field name")
			}
			if field[len(field)-1] == "filename" {
				if filenameSeen || strings.Join(field, " ") != "__data_loc char[] filename" ||
					strings.TrimSpace(columns[1]) != "offset:8" || strings.TrimSpace(columns[2]) != "size:4" {
					return errors.New("incompatible tracepoint filename locator")
				}
				filenameSeen = true
			}
			if field[len(field)-1] == "old_pid" && strings.TrimSpace(columns[1]) == "offset:16" &&
				strings.TrimSpace(columns[2]) == "size:4" {
				tailSeen = true
			}
		}
	}
	if !nameSeen || !idSeen || details && (!filenameSeen || !tailSeen) {
		return errors.New("missing required tracepoint metadata")
	}
	return nil
}

func hostNamespaces() error {
	for _, name := range []string{"pid", "user", "time"} {
		self, err := os.Stat("/proc/self/ns/" + name)
		if err != nil {
			return err
		}
		init, err := os.Stat("/proc/1/ns/" + name)
		if err != nil {
			return err
		}
		if !os.SameFile(self, init) {
			return fmt.Errorf("loader is outside PID 1's %s namespace", name)
		}
	}
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &clock); err != nil {
		return err
	}
	return nil
}

type StageError struct {
	Stage string
	Cause error
}

func (e *StageError) Error() string { return e.Stage + ": " + e.Cause.Error() }
func (e *StageError) Unwrap() error { return e.Cause }

func Failure(err error) (stage, class string) {
	stage, class = "runtime", "error"
	var e *StageError
	if errors.As(err, &e) {
		stage = e.Stage
	}
	switch {
	case errors.Is(err, fs.ErrPermission), errors.Is(err, unix.EPERM):
		class = "access_denied"
	case errors.Is(err, fs.ErrNotExist):
		class = "missing"
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, unix.ETIMEDOUT):
		class = "deadline"
	case errors.Is(err, unix.EPIPE):
		class = "broken_pipe"
	}
	return stage, class
}
