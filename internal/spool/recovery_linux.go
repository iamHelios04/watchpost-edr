//go:build linux

package spool

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

type Recovery struct {
	Scanned       int  `json:"scanned"`
	Copied        int  `json:"copied"`
	AlreadyCopied int  `json:"already_copied,omitempty"`
	Rejected      int  `json:"rejected"`
	Expired       int  `json:"expired"`
	Staging       int  `json:"staging"`
	Complete      bool `json:"complete"`
}

var ErrPartialRecovery = errors.New("spool recovery incomplete")

// Recover is offline and non-destructive. Never replay the destination
// automatically. An operator must review the counts and preserve the original.
func Recover(ctx context.Context, source, destination string, key []byte, limits Limits) (Recovery, error) {
	return recoverInto(ctx, source, destination, key, limits, false)
}

// ResumeRecovery verifies that every published destination record exactly
// matches an eligible source record before resuming an interrupted copy.
func ResumeRecovery(ctx context.Context, source, destination string, key []byte, limits Limits) (Recovery, error) {
	return recoverInto(ctx, source, destination, key, limits, true)
}

func recoverInto(ctx context.Context, source, destination string, key []byte, limits Limits, resume bool) (r Recovery, err error) {
	if err := ctx.Err(); err != nil {
		return r, err
	}
	src, err := lockDirectory(source, key, limits, nil)
	if err != nil {
		return r, err
	}
	defer func() {
		err = errors.Join(err, src.Close())
		if err != nil {
			r.Complete = false
		}
	}()
	dst, err := lockDirectory(destination, key, limits, nil)
	if err != nil {
		return r, err
	}
	defer func() { err = errors.Join(err, dst.Close()) }()
	if !resume {
		if files, e := dst.dir.ReadDir(1); !errors.Is(e, io.EOF) || len(files) != 0 {
			return r, errors.New("recovery requires an empty destination")
		}
	}
	files, err := src.dir.ReadDir(MaxRecords + 2)
	if err != nil && !errors.Is(err, io.EOF) {
		return r, err
	}
	if len(files) > MaxRecords+1 {
		return r, errors.New("recovery inventory exceeds limit")
	}
	// Disallow ambiguous identities even when only one of the copies authenticates.
	type sourceRecord struct {
		name   string
		copies int
	}
	ids := make(map[string]sourceRecord, len(files))
	for _, f := range files {
		if id, _, e := parseName(f.Name()); e == nil {
			prior := ids[id]
			ids[id] = sourceRecord{name: f.Name(), copies: prior.copies + 1}
		}
	}
	now := time.Now()
	if resume {
		pending, err := dst.scanInventory(ctx)
		if err != nil {
			return r, err
		}
		if dst.Usage().Records > limits.Records || dst.Usage().Bytes > limits.Bytes {
			return r, errors.New("recovery destination exceeds configured capacity")
		}
		for id, row := range dst.entries {
			if err := ctx.Err(); err != nil {
				return r, err
			}
			original := ids[id]
			if original.copies != 1 || original.name != row.name || row.when.After(now) ||
				now.Sub(row.when) >= limits.Age {
				return r, errors.New("recovery destination is outside eligible source set")
			}
			left, err := src.read(id, row)
			if err != nil {
				return r, err
			}
			right, err := dst.read(id, row)
			if err != nil {
				return r, err
			}
			if !bytes.Equal(left, right) {
				return r, errors.New("recovery destination payload differs from source")
			}
		}
		if err := ctx.Err(); err != nil {
			return r, err
		}
		if err := dst.discardPendingStage(pending); err != nil {
			return r, err
		}
		if err := dst.dir.Sync(); err != nil {
			return r, err
		}
		r.AlreadyCopied = len(dst.entries)
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return r, err
		}
		r.Scanned++
		name := f.Name()
		if strings.HasPrefix(name, pendingPrefix) {
			r.Staging++
			continue
		}
		id, when, e := parseName(name)
		if e != nil || ids[id].copies != 1 {
			r.Rejected++
			continue
		}
		if _, restored := dst.entries[id]; restored {
			continue
		}
		info, e := f.Info()
		if e != nil {
			return r, e
		}
		if !privateFile(info) || info.Size() < int64(src.sealer.Overhead()) || info.Size() > maxEncrypted {
			r.Rejected++
			continue
		}
		line, e := src.read(id, entry{name: name, size: info.Size(), when: when})
		if e != nil {
			r.Rejected++
			continue
		}
		if when.After(now) {
			r.Rejected++
			continue
		}
		if now.Sub(when) >= limits.Age {
			r.Expired++
			continue
		}
		if err := dst.Append(line, when); err != nil {
			return r, err
		}
		r.Copied++
	}
	if r.Scanned != r.Copied+r.AlreadyCopied {
		return r, ErrPartialRecovery
	}
	r.Complete = true
	return r, nil
}
