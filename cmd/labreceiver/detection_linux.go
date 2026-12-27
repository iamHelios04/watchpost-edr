//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"helios.local/edr/internal/detection"
	"helios.local/edr/schema/events"
)

// analyzeStore uses the same authenticated scope and file format as the registry writer.
func analyzeStore(root, key, tenant, endpoint string, out io.Writer) (err error) {
	if root == "" || key == "" || !events.ValidUUID(tenant) || !events.ValidUUID(endpoint) {
		return errors.New("detection requires state, storage key, tenant and endpoint")
	}
	seal, err := storageCipher(key)
	if err != nil {
		return err
	}
	store, err := openProtectedStore(filepath.Join(root, tenant, endpoint), endpoint, tenant+"/"+endpoint, [sha256.Size]byte{}, seal, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.dir.Close()) }()
	if _, err = store.dir.Seek(0, io.SeekStart); err != nil {
		return err
	}
	names, err := store.dir.Readdirnames(detection.MaxRecords + 1)
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) != store.count {
		return errors.New("detection inventory changed")
	}
	lines := make([][]byte, 0, len(names))
	for _, name := range names {
		line, err := store.readStored(name)
		if err != nil {
			return err
		}
		lines = append(lines, line)
	}
	report, err := detection.Evaluate(tenant, endpoint, lines)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}
