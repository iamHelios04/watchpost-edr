//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/governance"
	"helios.local/edr/schema/events"
)

type taskOptions struct {
	root, key, tenant, endpoint              string
	declaration, signature, authority, audit string
}

func taskInput(path string, max int) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "task input")
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > int64(max) {
		return nil, errors.New("expected a bounded regular task input file")
	}
	input, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(input) > max {
		return nil, errors.New("task input exceeds bound")
	}
	return input, nil
}

func (o taskOptions) evaluate(out io.Writer) (err error) {
	if !events.ValidUUID(o.tenant) || !events.ValidUUID(o.endpoint) || o.root == "" || o.key == "" ||
		o.declaration == "" || o.signature == "" || o.authority == "" || o.audit == "" {
		return errors.New("task analysis requires endpoint, tenant, encrypted state, authority, declaration, signature and audit directory")
	}
	f, err := auditFile(o.audit, o.root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	a := accessRecord{UID: os.Geteuid(), Tenant: o.tenant, Endpoint: o.endpoint, Format: "json", Purpose: "runtime_task_review"}
	if err := a.write(f, "started"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, a.write(f, "failed"))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	raw, err := taskInput(o.declaration, governance.MaxManifest)
	if err != nil {
		return err
	}
	sig, err := taskInput(o.signature, ed25519.SignatureSize)
	if err != nil {
		return err
	}
	authority, err := taskInput(o.authority, 4096)
	if err != nil {
		return err
	}
	block, rest := pem.Decode(authority)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("expected one PEM-encoded public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return errors.New("task authority must use Ed25519")
	}
	lines, err := snapshotLines(o.root, o.key, o.tenant, o.endpoint)
	if err != nil {
		return err
	}
	r, err := governance.Evaluate(o.tenant, o.endpoint, lines, raw, pub, sig)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	a.Snapshot, a.Declaration = r.Snapshot.Digest, r.Manifest
	return exportAudited(ctx, out, f, a, func(sink io.Writer) error { return json.NewEncoder(sink).Encode(r) })
}
