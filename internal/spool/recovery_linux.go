//go:build linux

package spool

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

type Recovery struct {
	Scanned  int  `json:"scanned"`
	Copied   int  `json:"copied"`
	Rejected int  `json:"rejected"`
	Expired  int  `json:"expired"`
	Staging  int  `json:"staging"`
	Complete bool `json:"complete"`
}

var ErrPartialRecovery = errors.New("spool recovery incomplete")

// Recover is offline and non-destructive. Never replay the destination
// automatically. An operator must review the counts and preserve the original.
func Recover(ctx context.Context, source, destination string, key []byte, limits Limits) (r Recovery, err error) {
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
	if files, e := dst.dir.ReadDir(1); !errors.Is(e, io.EOF) || len(files) != 0 {
		return r, errors.New("recovery requires an empty destination")
	}
	files, err := src.dir.ReadDir(MaxRecords + 2)
	if err != nil && !errors.Is(err, io.EOF) {
		return r, err
	}
	if len(files) > MaxRecords+1 {
		return r, errors.New("recovery inventory exceeds limit")
	}
	// Disallow ambiguous identities even when only one of the copies authenticates.
	ids := make(map[string]int, len(files))
	for _, f := range files {
		if id, _, e := parseName(f.Name()); e == nil {
			ids[id]++
		}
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
		if e != nil || ids[id] != 1 {
			r.Rejected++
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
		now := time.Now()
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
	if r.Scanned != r.Copied {
		return r, ErrPartialRecovery
	}
	r.Complete = true
	return r, nil
}
