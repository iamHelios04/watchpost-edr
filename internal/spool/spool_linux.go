//go:build linux

// Package spool stores encrypted, bounded event lines for offline replay.
package spool

import (
	"bytes"
	"container/heap"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/schema/events"
)

const DefaultRecords = 4096
const DefaultBytes = 16 << 20
const MaxRecords = 50000
const MaxBytes = 1 << 30
const recordSuffix = ".evt"
const pendingPrefix = ".pending-"
const maxEncrypted = events.MaxLine + 28

var ErrFull = errors.New("spool capacity reached")
var ErrExpired = errors.New("spool entry expired")

type Limits struct {
	Records      int
	Bytes        int64
	Age          time.Duration
	ReserveBytes int64
}

// Append, Head, Ack and Usage support a concurrent collector and delivery
// worker. Replay, SendPending, Expire and Close require exclusive caller use.
type Spool struct {
	mu        sync.Mutex
	root      *os.Root
	dir       *os.File
	sealer    cipher.AEAD
	previous  cipher.AEAD
	limits    Limits
	endpoint  string
	entries   map[string]entry
	order     recordOrder
	used      int64
	unsynced  bool
	Recovered int
}

type recordOrder struct {
	ids       []string
	positions map[string]int
	entries   map[string]entry
}

func (o recordOrder) Len() int           { return len(o.ids) }
func (o recordOrder) Less(i, j int) bool { return o.entries[o.ids[i]].name < o.entries[o.ids[j]].name }
func (o recordOrder) Swap(i, j int) {
	o.ids[i], o.ids[j] = o.ids[j], o.ids[i]
	o.positions[o.ids[i]], o.positions[o.ids[j]] = i, j
}
func (o *recordOrder) Push(value any) {
	id := value.(string)
	o.positions[id] = len(o.ids)
	o.ids = append(o.ids, id)
}
func (o *recordOrder) Pop() any {
	i := len(o.ids) - 1
	id := o.ids[i]
	o.ids[i] = ""
	o.ids = o.ids[:i]
	delete(o.positions, id)
	return id
}

type entry struct {
	name string
	size int64
	when time.Time
}

func Open(path string, key []byte, limits Limits) (*Spool, error) {
	return open(context.Background(), path, key, limits, nil, "")
}

// OpenForEndpoint verifies the entire backlog against the service identity
// before the writer or sender can use it. Offline tools keep their own scope.
func OpenForEndpoint(ctx context.Context, path string, key []byte, limits Limits, endpoint string) (*Spool, error) {
	if !events.ValidUUID(endpoint) {
		return nil, errors.New("invalid spool endpoint")
	}
	return open(ctx, path, key, limits, nil, endpoint)
}

func newSealer(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid spool key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func open(ctx context.Context, path string, key []byte, limits Limits, previous cipher.AEAD, endpoint string) (*Spool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := lockDirectory(path, key, limits, previous)
	if err != nil {
		return nil, err
	}
	s.endpoint = endpoint
	if err = s.inventory(ctx); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func lockDirectory(path string, key []byte, limits Limits, previous cipher.AEAD) (_ *Spool, err error) {
	if limits.Records < 1 || limits.Records > MaxRecords ||
		limits.Bytes < maxEncrypted || limits.Bytes > MaxBytes || limits.Age <= 0 || limits.Age > 7*24*time.Hour || limits.ReserveBytes < 0 || limits.ReserveBytes > MaxBytes {
		return nil, errors.New("invalid spool limits")
	}
	sealer, err := newSealer(key)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	s := &Spool{root: root, sealer: sealer, previous: previous, limits: limits, entries: make(map[string]entry)}
	s.order = recordOrder{positions: make(map[string]int), entries: s.entries}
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
	return s, nil
}

func (s *Spool) inventory(ctx context.Context) error {
	pending, err := s.scanInventory(ctx)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pending != "" {
		return s.discardPendingStage(pending)
	}
	// A prior process can have stopped between rename and directory sync.
	return s.dir.Sync()
}

// scanInventory authenticates published records without changing the directory.
func (s *Spool) scanInventory(ctx context.Context) (string, error) {
	// Keep directory entries transient even when recovering a full queue.
	// Build the ordered index once after every published file authenticates.
	var pending string
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		files, err := s.dir.ReadDir(256)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		for _, file := range files {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if strings.HasPrefix(file.Name(), pendingPrefix) {
				if pending != "" {
					return "", errors.New("multiple incomplete spool writes")
				}
				pending = file.Name()
			}
			if err := s.indexEntry(file); err != nil {
				return "", err
			}
		}
	}
	heap.Init(&s.order)
	return pending, nil
}

func (s *Spool) indexEntry(file os.DirEntry) error {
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
		return nil
	}
	if len(s.entries) >= MaxRecords {
		return errors.New("spool inventory exceeds limit")
	}
	if _, duplicate := s.entries[id]; duplicate || info.Size() < int64(s.sealer.Overhead()) {
		return errors.New("corrupt spool inventory")
	}
	e := entry{name: name, size: info.Size(), when: when}
	if _, err := s.read(id, e); err != nil {
		return err
	}
	s.entries[id] = e
	s.order.Push(id)
	s.used += e.size
	return nil
}

func (s *Spool) discardPendingStage(name string) error {
	if name == "" {
		return nil
	}
	if err := s.root.Remove(name); err != nil {
		return err
	}
	if err := s.dir.Sync(); err != nil {
		return err
	}
	s.Recovered++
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
	line, _, err := s.readRecord(id, e)
	return line, err
}

func (s *Spool) readRecord(id string, e entry) ([]byte, bool, error) {
	return s.decodeRecord(id, e, nil)
}
func (s *Spool) decodeRecord(id string, e entry, out *events.Event) ([]byte, bool, error) {
	f, err := s.root.OpenFile(e.name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	info, checkErr := f.Stat()
	if checkErr != nil || !privateFile(info) || info.Size() != e.size {
		return nil, false, errors.Join(errors.New("spool entry changed"), checkErr, f.Close())
	}
	sealed, readErr := io.ReadAll(io.LimitReader(f, maxEncrypted+1))
	if err := errors.Join(readErr, f.Close()); err != nil {
		return nil, false, err
	}
	if int64(len(sealed)) != e.size {
		return nil, false, errors.New("spool entry length mismatch")
	}
	line, err := s.sealer.Open(nil, nil, sealed, []byte(e.name))
	usedPrevious := false
	if err != nil && s.previous != nil {
		line, err = s.previous.Open(nil, nil, sealed, []byte(e.name))
		usedPrevious = true
	}
	if err != nil {
		return nil, false, errors.New("spool authentication failed")
	}
	event, err := events.ParseLine(line)
	if err != nil || event.EventID != id {
		return nil, false, errors.New("invalid authenticated event")
	}
	if s.endpoint != "" && event.Host.EndpointID != s.endpoint {
		return nil, false, errors.New("spool endpoint mismatch")
	}
	if out != nil {
		*out = event
	}
	return line, usedPrevious, nil
}

// Append returns after syncing both the record and its directory entry.
func (s *Spool) Append(line []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.append(line, now, nil)
}

func (s *Spool) append(line []byte, now time.Time, checkpoint func(string)) (err error) {
	event, err := events.ParseLine(line)
	if err != nil {
		return errors.New("invalid spool event")
	}
	if s.endpoint != "" && event.Host.EndpointID != s.endpoint {
		return errors.New("spool endpoint mismatch")
	}
	if old, exists := s.entries[event.EventID]; exists {
		saved, err := s.read(event.EventID, old)
		if err != nil {
			return err
		}
		if !bytes.Equal(saved, line) {
			return errors.New("conflicting spool event identity")
		}
		return s.syncDirectory()
	}
	name := fmt.Sprintf("%019d-%s%s", now.UnixNano(), event.EventID, recordSuffix)
	if _, _, err := parseName(name); err != nil {
		return errors.New("invalid spool time")
	}
	size := int64(len(line) + s.sealer.Overhead())
	if len(s.entries) >= s.limits.Records || size > s.limits.Bytes-s.used {
		return ErrFull
	}
	if s.limits.ReserveBytes > 0 {
		var fs unix.Statfs_t
		if err := unix.Fstatfs(int(s.dir.Fd()), &fs); err != nil {
			return err
		}
		if fs.Bsize <= 0 {
			return errors.New("invalid spool filesystem block size")
		}
		// Leave room for the requested reserve and the new payload. Other
		// writers still share the filesystem and may consume free space.
		blocks := uint64((s.limits.ReserveBytes+size-1)/fs.Bsize + 2)
		if fs.Bavail < blocks {
			return ErrFull
		}
	}
	published, err := s.writeRecord(name, line, checkpoint)
	if !published && (errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT)) {
		// A failed cleanup is a different failure. Never retry over a stage.
		if _, statErr := s.root.Lstat(pendingPrefix + name); errors.Is(statErr, os.ErrNotExist) {
			return errors.Join(ErrFull, err)
		}
	}
	if published {
		s.entries[event.EventID] = entry{name: name, when: now, size: size}
		heap.Push(&s.order, event.EventID)
		s.used += size
	}
	return err
}

// writeRecord publishes an encrypted record atomically. On a directory-sync
// failure, published distinguishes a visible rename from a pre-rename failure.
func (s *Spool) writeRecord(name string, line []byte, checkpoint func(string)) (published bool, err error) {
	sealed := s.sealer.Seal(nil, nil, line, []byte(name))
	pending := pendingPrefix + name
	f, err := s.root.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false, err
	}
	defer func() {
		if err != nil && !published {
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
		return false, err
	}
	if checkpoint != nil {
		checkpoint("after-file-sync")
	}
	if err = s.root.Rename(pending, name); err != nil {
		return false, err
	}
	published = true
	if checkpoint != nil {
		checkpoint("after-rename")
	}
	if err := s.syncDirectory(); err != nil {
		return true, err
	}
	if checkpoint != nil {
		checkpoint("after-directory-sync")
	}
	return true, nil
}

// syncDirectory records whether a visible rename or removal still needs a
// durability barrier. During online operation its caller holds the spool lock.
func (s *Spool) syncDirectory() error {
	err := s.dir.Sync()
	s.unsynced = err != nil
	return err
}

// Rotate re-encrypts existing records while the writer is stopped. Keep both
// keys until it succeeds. After an interrupted run, retry with both keys in
// the original order. Existing record IDs, age and ordering are preserved.
func Rotate(ctx context.Context, path string, previous, next []byte, limits Limits) (int, error) {
	return rotate(ctx, path, previous, next, limits, nil)
}

func rotate(ctx context.Context, path string, previous, next []byte, limits Limits, checkpoint func(string)) (count int, err error) {
	if subtle.ConstantTimeCompare(previous, next) == 1 {
		return 0, errors.New("rotation requires distinct spool keys")
	}
	old, err := newSealer(previous)
	if err != nil {
		return 0, err
	}
	s, err := open(ctx, path, next, limits, old, "")
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	return s.reencrypt(ctx, checkpoint)
}

func (s *Spool) reencrypt(ctx context.Context, checkpoint func(string)) (count int, err error) {
	for _, id := range s.ordered() {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		e := s.entries[id]
		line, usedPrevious, err := s.readRecord(id, e)
		if err != nil {
			return count, err
		}
		if usedPrevious {
			if _, err := s.writeRecord(e.name, line, checkpoint); err != nil {
				return count, err
			}
			count++
		}
	}
	return count, s.dir.Sync()
}

type Usage struct {
	Records int   `json:"records"`
	Bytes   int64 `json:"bytes"`
}

func (s *Spool) Usage() Usage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Usage{Records: len(s.entries), Bytes: s.used}
}

// Head returns a copy of the oldest durable record. The single online sender
// releases it through Ack after its authenticated peer accepts the payload.
func (s *Spool) Head() (string, []byte, error) {
	e, line, err := s.HeadEvent()
	return e.EventID, line, err
}

// HeadEvent shares the authenticated decode with the sender.
func (s *Spool) HeadEvent() (event events.Event, line []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unsynced {
		if err := s.syncDirectory(); err != nil {
			return event, nil, err
		}
	}
	if s.order.Len() == 0 {
		return event, nil, nil
	}
	id := s.order.ids[0]
	head := s.entries[id]
	now := time.Now()
	if head.when.After(now) {
		return event, nil, errors.New("spool clock moved backward")
	}
	if now.Sub(head.when) >= s.limits.Age {
		return event, nil, ErrExpired
	}
	line, _, err = s.decodeRecord(id, head, &event)
	return event, line, err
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
	if s.unsynced {
		if err := s.syncDirectory(); err != nil {
			return err
		}
	}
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
		if err := s.AckExact(event.EventID, line); err != nil {
			return err
		}
		count++
		return nil
	})
	return count, err
}

func (s *Spool) Ack(id string) error { return s.retire(id, nil) }

// AckExact requires the authenticated bytes still on disk to match the
// delivered line. Unlike manual idempotent removal, absence is an error.
func (s *Spool) AckExact(id string, confirmed []byte) error {
	if len(confirmed) == 0 {
		return errors.New("missing confirmed payload")
	}
	return s.retire(id, confirmed)
}
func (s *Spool) retire(id string, confirmed []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, exists := s.entries[id]
	if !exists {
		if confirmed != nil {
			return errors.New("confirmed record missing")
		}
		return nil
	}
	stored, err := s.read(id, e)
	if err != nil {
		return err
	}
	if confirmed != nil && !bytes.Equal(confirmed, stored) {
		return errors.New("confirmed record changed")
	}
	if err := s.root.Remove(e.name); err != nil {
		return err
	}
	s.used -= e.size
	heap.Remove(&s.order, s.order.positions[id])
	delete(s.entries, id)
	return s.syncDirectory()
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

// Pressure is a nonblocking sample for watchdog reporting. Never hold up
// a heartbeat waiting for a concurrent filesystem synchronization.
func (s *Spool) Pressure() (string, bool) {
	if !s.mu.TryLock() {
		return "", false
	}
	defer s.mu.Unlock()
	switch {
	case len(s.entries) >= s.limits.Records || s.used >= s.limits.Bytes:
		return "full", true
	case len(s.entries)*10 >= s.limits.Records*9 || s.used*10 >= s.limits.Bytes*9:
		return "high", true
	default:
		return "normal", true
	}
}
