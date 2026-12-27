package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"helios.local/edr/internal/governance"
	"helios.local/edr/schema/events"
)

// stream reads a dedicated, trusted local pipe. Each provisional export is
// journaled before delivery so a broken consumer leaves recoverable evidence.
func (o taskOptions) stream(in governance.Inputs, src io.Reader, out io.Writer, f *os.File, a *accessRecord) error {
	stream, err := governance.OpenStream(o.tenant, o.endpoint, in, time.Now())
	if err != nil {
		return err
	}
	deadline := stream.Deadline()
	if o.expires != 0 && o.expires < deadline.Unix() {
		deadline = time.Unix(o.expires, 0)
	}
	if input, ok := src.(*os.File); ok {
		if err := input.SetReadDeadline(deadline); err != nil && !errors.Is(err, os.ErrNoDeadline) {
			return err
		}
	}
	proof, signer := stream.Proof()
	a.Registry, a.Approval, a.Approver, a.Signer = proof.Registry, proof.Approval, proof.Approver, signer
	digest := sha256.Sum256(in.Receipt)
	a.Declaration = hex.EncodeToString(digest[:])
	if err := a.write(f, "export_authorized"); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(src, events.MaxLine)
	hash := sha256.New()
	sink := io.MultiWriter(out, hash)
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			break
		}
		if err != nil {
			return errors.New("truncated or oversized live input")
		}
		signal, err := stream.Observe(line, time.Now())
		if err != nil {
			return err
		}
		if signal == nil {
			continue
		}
		if err := o.checkTrust(); err != nil {
			return err
		}
		data, err := json.Marshal(signal)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if _, err = f.Write(data); err != nil {
			return err
		}
		if err = f.Sync(); err != nil {
			return err
		}
		if output, ok := out.(*os.File); ok {
			limit := time.Now().Add(5 * time.Second)
			if limit.After(deadline) {
				limit = deadline
			}
			if err := output.SetWriteDeadline(limit); err != nil && !errors.Is(err, os.ErrNoDeadline) {
				return err
			}
		}
		if _, err = sink.Write(data); err != nil {
			return err
		}
	}
	if err := o.checkTrust(); err != nil {
		return err
	}
	if !stream.Complete() || !time.Now().Before(deadline) {
		return errors.New("incomplete live worker lifecycle")
	}
	a.ExportDigest = hex.EncodeToString(hash.Sum(nil))
	return a.write(f, "exported")
}
