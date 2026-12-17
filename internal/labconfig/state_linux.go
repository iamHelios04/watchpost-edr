//go:build linux

package labconfig

import (
	"crypto/sha256"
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
	Endpoint string
	Audience string
	Sequence uint64
	Observed int64
	Digest   [32]byte
}

// VerifyAndRemember records the newest authorized configuration before attach.
// A retry of the identical signed configuration is safe within its lifetime.
// Use one operator-provisioned private directory per endpoint and audience.
func VerifyAndRemember(path string, data, public []byte, endpoint, audience string, minimum uint64, now time.Time) (Settings, error) {
	s, err := Verify(data, public, endpoint, audience, minimum, now)
	if err != nil {
		return Settings{}, err
	}
	payload, err := json.Marshal(s)
	if err != nil {
		return Settings{}, err
	}
	next := checkpoint{endpoint, audience, s.Sequence, now.Unix(), sha256.Sum256(payload)}
	if err := remember(path, next); err != nil {
		return Settings{}, err
	}
	return s, nil
}

func remember(path string, next checkpoint) (err error) {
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
	const name = "config-floor.json"
	current, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil {
		f := os.NewFile(uintptr(current), name)
		old, readErr := readCheckpoint(f)
		if err := errors.Join(readErr, f.Close()); err != nil {
			return err
		}
		if old.Endpoint != next.Endpoint || old.Audience != next.Audience || next.Sequence < old.Sequence || next.Observed < old.Observed || (next.Sequence == old.Sequence && next.Digest != old.Digest) {
			return errors.New("configuration rollback, clock regression or scope conflict")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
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
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1024 {
		return state, errors.New("invalid configuration state")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || int64(len(raw)) != info.Size() || !canonical(raw, &state) || state.Sequence == 0 || state.Observed <= 0 {
		return state, errors.New("corrupt configuration state")
	}
	return state, nil
}
