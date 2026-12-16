//go:build linux

// Package spool stores encrypted, bounded event lines for offline replay.
package spool

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/schema/events"
)

const MaxRecords = 4096
const MaxBytes = 16 << 20
const recordSuffix = ".evt"
const pendingPrefix = ".pending-"
const maxEncrypted = events.MaxLine + 28

var ErrFull = errors.New("spool capacity reached")
var ErrExpired = errors.New("spool entry expired")

type Limits struct {
	Records int
	Bytes   int64
	Age     time.Duration
}

type Spool struct {
	root      *os.Root
	dir       *os.File
	sealer    cipher.AEAD
	limits    Limits
	entries   map[string]entry
	used      int64
	Recovered int
}

type entry struct {
	name string
	size int64
	when time.Time
}

func Open(path string, key []byte, limits Limits) (_ *Spool, err error) {
	if len(key) != 32 || limits.Records < 1 || limits.Records > MaxRecords ||
		limits.Bytes < maxEncrypted || limits.Bytes > MaxBytes || limits.Age <= 0 || limits.Age > 7*24*time.Hour {
		return nil, errors.New("invalid spool key or limits")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	sealer, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	s := &Spool{root: root, sealer: sealer, limits: limits, entries: make(map[string]entry)}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.Close())
		}
	}()
	s.dir, err = root.Open(".")
	if err != nil {
		return nil, err
	}
	info, err := s.dir.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0700 {
		return nil, errors.New("spool must be an owned private directory")
	}
	if err = unix.Flock(int(s.dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, fmt.Errorf("lock spool: %w", err)
	}
	if err = s.inventory(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Spool) inventory() error {
	files, err := s.dir.ReadDir(MaxRecords + 2)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if len(files) > MaxRecords+1 {
		return errors.New("spool inventory exceeds limit")
	}
	pending := ""
	for _, file := range files {
		name := file.Name()
		final := strings.TrimPrefix(name, pendingPrefix)
		id, when, err := parseName(final)
		if err != nil {
			return err
		}
		info, err := file.Info()
		if err != nil {
			return err
		}
		if !privateFile(info) || info.Size() > maxEncrypted {
			return errors.New("unexpected spool entry")
		}
		if final != name {
			if pending != "" {
				return errors.New("multiple incomplete spool writes")
			}
			pending = name
			continue
		}
		if _, duplicate := s.entries[id]; duplicate || info.Size() < int64(s.sealer.Overhead()) {
			return errors.New("corrupt spool inventory")
		}
		e := entry{name: name, size: info.Size(), when: when}
		if _, err := s.read(id, e); err != nil {
			return err
		}
		s.entries[id] = e
		s.used += e.size
	}
	if pending != "" {
		if err := s.root.Remove(pending); err != nil {
			return err
		}
		if err := s.dir.Sync(); err != nil {
			return err
		}
		s.Recovered++
	}
	return nil
}

func privateFile(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1 && info.Mode().IsRegular() && info.Mode().Perm() == 0600
}

func parseName(name string) (string, time.Time, error) {
	base, ok := strings.CutSuffix(name, recordSuffix)
	stamp, id, sep := strings.Cut(base, "-")
	ns, err := strconv.ParseInt(stamp, 10, 64)
	if !ok || !sep || err != nil || ns <= 0 || fmt.Sprintf("%019d", ns) != stamp || !events.ValidUUID(id) {
		return "", time.Time{}, errors.New("invalid spool entry name")
	}
	return id, time.Unix(0, ns), nil
}

func (s *Spool) read(id string, e entry) ([]byte, error) {
	f, err := s.root.OpenFile(e.name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, checkErr := f.Stat()
	if checkErr != nil || !privateFile(info) || info.Size() != e.size {
		return nil, errors.Join(errors.New("spool entry changed"), checkErr, f.Close())
	}
	sealed, readErr := io.ReadAll(io.LimitReader(f, maxEncrypted+1))
	if err := errors.Join(readErr, f.Close()); err != nil {
		return nil, err
	}
	if int64(len(sealed)) != e.size {
		return nil, errors.New("spool entry length mismatch")
	}
	line, err := s.sealer.Open(nil, nil, sealed, []byte(e.name))
	if err != nil {
		return nil, errors.New("spool authentication failed")
	}
	event, err := events.ParseLine(line)
	if err != nil || event.EventID != id {
		return nil, errors.New("invalid authenticated event")
	}
	return line, nil
}

// Append returns after syncing both the record and its directory entry.
func (s *Spool) Append(line []byte, now time.Time) error {
	return s.append(line, now, nil)
}

func (s *Spool) append(line []byte, now time.Time, checkpoint func(string)) (err error) {
	event, err := events.ParseLine(line)
	if err != nil {
		return errors.New("invalid spool event")
	}
	if old, exists := s.entries[event.EventID]; exists {
		saved, err := s.read(event.EventID, old)
		if err != nil {
			return err
		}
		if !bytes.Equal(saved, line) {
			return errors.New("conflicting spool event identity")
		}
		return s.dir.Sync()
	}
	name := fmt.Sprintf("%019d-%s%s", now.UnixNano(), event.EventID, recordSuffix)
	if _, _, err := parseName(name); err != nil {
		return errors.New("invalid spool time")
	}
	size := int64(len(line) + s.sealer.Overhead())
	if len(s.entries) >= s.limits.Records || size > s.limits.Bytes-s.used {
		return ErrFull
	}
	sealed := s.sealer.Seal(nil, nil, line, []byte(name))
	pending := pendingPrefix + name
	f, err := s.root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			if cleanupErr := s.root.Remove(pending); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
				err = errors.Join(err, cleanupErr)
			}
		}
	}()
	_, writeErr := f.Write(sealed)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if err = errors.Join(writeErr, f.Close()); err != nil {
		return err
	}
	if checkpoint != nil {
		checkpoint("after-file-sync")
	}
	if err = s.root.Rename(pending, name); err != nil {
		return err
	}
	s.entries[event.EventID] = entry{name: name, when: now, size: size}
	s.used += size
	if checkpoint != nil {
		checkpoint("after-rename")
	}
	if err := s.dir.Sync(); err != nil {
		return err
	}
	if checkpoint != nil {
		checkpoint("after-directory-sync")
	}
	return nil
}

func (s *Spool) ordered() []string {
	ids := make([]string, 0, len(s.entries))
	for id := range s.entries {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return s.entries[ids[i]].name < s.entries[ids[j]].name })
	return ids
}

func (s *Spool) Replay(now time.Time, accept func([]byte) error) error {
	return s.replay(func() time.Time { return now }, accept)
}

func (s *Spool) replay(clock func() time.Time, accept func([]byte) error) error {
	for _, id := range s.ordered() {
		e := s.entries[id]
		if e.when.After(clock()) {
			return errors.New("spool clock moved backward")
		}
		line, err := s.read(id, e)
		if err != nil {
			return err
		}
		if clock().Sub(e.when) >= s.limits.Age {
			return ErrExpired
		}
		if err := accept(line); err != nil {
			return err
		}
	}
	return nil
}

// SendPending releases a record only after its authenticated sender accepts it.
func (s *Spool) SendPending(now time.Time, send func([]byte) error) (int, error) {
	count := 0
	start := time.Now()
	err := s.replay(func() time.Time { return now.Add(time.Since(start)) }, func(line []byte) error {
		event, err := events.ParseLine(line)
		if err != nil {
			return err
		}
		if err := send(line); err != nil {
			return err
		}
		if err := s.Ack(event.EventID); err != nil {
			return err
		}
		count++
		return nil
	})
	return count, err
}

func (s *Spool) Ack(id string) error {
	e, exists := s.entries[id]
	if !exists {
		return nil
	}
	if _, err := s.read(id, e); err != nil {
		return err
	}
	if err := s.root.Remove(e.name); err != nil {
		return err
	}
	s.used -= e.size
	delete(s.entries, id)
	return s.dir.Sync()
}

func (s *Spool) Expire(now time.Time) (int, error) {
	count := 0
	for _, id := range s.ordered() {
		if now.Sub(s.entries[id].when) < s.limits.Age {
			break
		}
		if err := s.Ack(id); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

func (s *Spool) Close() error {
	var err error
	if s.dir != nil {
		err = s.dir.Close()
		s.dir = nil
	}
	if s.root != nil {
		err = errors.Join(err, s.root.Close())
		s.root = nil
	}
	return err
}
