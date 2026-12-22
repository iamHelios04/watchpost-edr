//go:build linux

package labconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type checkpoint struct {
	Endpoint      string
	Audience      string
	Sequence      uint64
	Observed      int64
	Digest        [32]byte
	Authorization []byte `json:"authorization,omitempty"`
}

// VerifyAndRemember records the newest authorized configuration before attach.
// A retry of the identical signed configuration is safe within its lifetime.
// Use one operator-provisioned private directory per endpoint and audience.
func VerifyAndRemember(path string, data, public []byte, endpoint, audience string, minimum uint64, now time.Time) (Settings, error) {
	return VerifySession(path, data, public, endpoint, audience, minimum, 0, now)
}

func changeState(path, endpoint, audience string, now time.Time, update func(checkpoint) (checkpoint, error)) (err error) {
	if now.Unix() <= 0 {
		return errors.New("invalid configuration clock")
	}
	if !filepath.IsAbs(path) {
		return errors.New("absolute configuration state path required")
	}
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dir := os.NewFile(uintptr(fd), "configuration state")
	defer func() { err = errors.Join(err, dir.Close()) }()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return errors.New("insecure configuration directory")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	old := checkpoint{Endpoint: endpoint, Audience: audience}
	const name = "config-floor.json"
	current, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		f := os.NewFile(uintptr(current), name)
		var readErr error
		old, readErr = readCheckpoint(f)
		if err := errors.Join(readErr, f.Close()); err != nil {
			return err
		}
		if old.Endpoint != endpoint || old.Audience != audience || now.Unix() < old.Observed {
			return errors.New("configuration clock regression or scope conflict")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	next, err := update(old)
	if err != nil {
		return err
	}
	next.Observed = now.Unix()
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	const stage = ".config-floor.pending"
	// Only recover a private regular staging file left by a prior interrupted write.
	var st unix.Stat_t
	if err := unix.Fstatat(fd, stage, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Nlink != 1 || st.Uid != stat.Uid {
			return errors.New("unexpected configuration staging file")
		}
		if err := unix.Unlinkat(fd, stage, 0); err != nil {
			return err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	tmp, err := unix.Openat(fd, stage, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(tmp), stage)
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = unix.Renameat(fd, stage, fd, name); err != nil {
		return err
	}
	return dir.Sync()
}

func readCheckpoint(f *os.File) (checkpoint, error) {
	var state checkpoint
	info, err := f.Stat()
	if err != nil {
		return state, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return state, errors.New("invalid configuration state")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || int64(len(raw)) != info.Size() || !canonical(raw, &state) || (state.Sequence == 0 && len(state.Authorization) == 0) || state.Observed <= 0 {
		return state, errors.New("corrupt configuration state")
	}
	return state, nil
}

// Check reads only the atomically published checkpoint. A writer may be
// staging its successor. Never treat an incomplete stage as authorization.
func (l *Lease) Check(now time.Time) (err error) {
	if l.path == "" || now.Unix() < l.accepted.Observed || now.Unix() >= l.expires {
		return errors.New("invalid policy lease time")
	}
	fd, err := unix.Open(l.path, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Close(fd)) }()
	var stat unix.Stat_t
	if err = unix.Fstat(fd, &stat); err != nil {
		return err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&0777 != 0700 {
		return errors.New("insecure policy directory")
	}
	current, err := unix.Openat(fd, "config-floor.json", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(current), "policy lease")
	state, readErr := readCheckpoint(f)
	if err := errors.Join(readErr, f.Close()); err != nil {
		return err
	}
	expected := l.accepted
	if state.Endpoint != expected.Endpoint || state.Audience != expected.Audience || state.Sequence != expected.Sequence ||
		state.Digest != expected.Digest || !bytes.Equal(state.Authorization, expected.Authorization) ||
		state.Observed < expected.Observed || state.Observed > now.Unix() {
		return errors.New("configuration superseded or withdrawn")
	}
	return nil
}
