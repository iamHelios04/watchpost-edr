//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/behavior"
	"helios.local/edr/internal/detection"
	"helios.local/edr/internal/investigation"
	"helios.local/edr/schema/events"
)

type accessRecord struct {
	Phase        string `json:"phase"`
	At           string `json:"at"`
	UID          int    `json:"effective_uid"`
	Tenant       string `json:"tenant_id"`
	Endpoint     string `json:"endpoint_id"`
	Finding      string `json:"finding_id,omitempty"`
	Purpose      string `json:"purpose,omitempty"`
	Declaration  string `json:"declaration_sha256,omitempty"`
	Registry     string `json:"registry_sha256,omitempty"`
	Approval     string `json:"approval_sha256,omitempty"`
	Signer       string `json:"runtime_signer_sha256,omitempty"`
	Approver     string `json:"approver_sha256,omitempty"`
	Format       string `json:"format"`
	Snapshot     string `json:"snapshot_sha256,omitempty"`
	Baseline     string `json:"baseline_sha256,omitempty"`
	ExportDigest string `json:"export_sha256,omitempty"`
}

func (a accessRecord) write(f *os.File, phase string) error {
	a.Phase = phase
	a.At = time.Now().UTC().Format(time.RFC3339Nano)
	if err := json.NewEncoder(f).Encode(a); err != nil {
		return err
	}
	return f.Sync()
}

func auditFile(path string, roots ...string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("expected a separate absolute audit directory")
	}
	actual, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	for _, root := range roots {
		if root == "" {
			continue
		}
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, err
		}
		abs, err = filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, err
		}
		rel, err := filepath.Rel(abs, actual)
		if err != nil {
			return nil, err
		}
		if rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, errors.New("audit directory overlaps evidence")
		}
	}
	fd, err := unix.Open(path, unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), "audit")
	defer dir.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	if stat.Uid != uint32(os.Geteuid()) || stat.Mode&07777 != 0700 {
		return nil, errors.New("audit directory must be owned and mode 0700")
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	names, err := dir.Readdirnames(4096)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) >= 4096 {
		return nil, errors.New("audit directory full")
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".jsonl") || !events.ValidUUID(strings.TrimSuffix(name, ".jsonl")) {
			return nil, errors.New("expected dedicated audit directory")
		}
	}
	id, err := events.NewUUID(rand.Reader)
	if err != nil {
		return nil, err
	}
	fileFD, err := unix.Openat(fd, id+".jsonl", unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fileFD), "case audit")
	if err := dir.Sync(); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

type caseOptions struct {
	root, key, tenant, endpoint, id, format, audit, baseline, approved string
	behavioral                                                         bool
}

type caseWriter struct {
	ctx context.Context
	w   io.Writer
}

func (w caseWriter) Write(data []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.w.Write(data)
}

func (o caseOptions) open(out io.Writer) (err error) {
	if !events.ValidUUID(o.tenant) || !events.ValidUUID(o.endpoint) || len(o.id) != 64 || o.id != strings.ToLower(o.id) {
		return errors.New("invalid finding scope")
	}
	if _, err := hex.DecodeString(o.id); err != nil {
		return errors.New("invalid finding ID")
	}
	if o.format != "json" && o.format != "html" {
		return errors.New("expected html or json case format")
	}
	if o.behavioral && (o.approved == "" || o.baseline == "") {
		return errors.New("behavioral investigation requires an approved reference")
	}
	f, err := auditFile(o.audit, o.root, o.baseline)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	a := accessRecord{UID: os.Geteuid(), Tenant: o.tenant, Endpoint: o.endpoint, Finding: o.id, Format: o.format}
	if err = a.write(f, "started"); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, a.write(f, "failed"))
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lines, err := snapshotLines(o.root, o.key, o.tenant, o.endpoint)
	if err != nil {
		return err
	}
	current, err := behavior.Parse(o.tenant, o.endpoint, lines)
	if err != nil {
		return err
	}
	snap := current.Describe()
	a.Snapshot = snap.Digest
	var selected investigation.Selection
	var baseline *behavior.Description
	if o.behavioral {
		if err := ctx.Err(); err != nil {
			return err
		}
		base, err := behavioralSnapshot(o.baseline, o.key, o.tenant, o.endpoint)
		if err != nil {
			return err
		}
		report, err := behavior.Compare(base, current, o.approved)
		if err != nil {
			return err
		}
		selected, err = investigation.BehavioralFinding(report, o.id)
		if err != nil {
			return err
		}
		baseline = &report.Baseline
		a.Baseline = baseline.Digest
	} else {
		report, err := detection.Evaluate(o.tenant, o.endpoint, lines)
		if err != nil {
			return err
		}
		selected, err = investigation.RuleFinding(report, o.id)
		if err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c, err := investigation.Build(snap, baseline, selected, lines)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return exportAudited(ctx, out, f, a, func(sink io.Writer) error {
		if o.format == "html" {
			return investigation.WriteHTML(sink, c)
		}
		return json.NewEncoder(sink).Encode(c)
	})
}

func exportAudited(ctx context.Context, out io.Writer, f *os.File, a accessRecord, encode func(io.Writer) error) error {
	if sink, ok := out.(*os.File); ok {
		deadline, _ := ctx.Deadline()
		if e := sink.SetWriteDeadline(deadline); e != nil && !errors.Is(e, os.ErrNoDeadline) {
			return e
		}
	}
	hash := sha256.New()
	sink := bufio.NewWriterSize(caseWriter{ctx, io.MultiWriter(out, hash)}, 32768)
	if err := a.write(f, "export_authorized"); err != nil {
		return err
	}
	if err := encode(sink); err != nil {
		return err
	}
	if err := sink.Flush(); err != nil {
		return err
	}
	a.ExportDigest = hex.EncodeToString(hash.Sum(nil))
	return a.write(f, "exported")
}
