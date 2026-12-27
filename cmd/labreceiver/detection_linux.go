//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"

	"helios.local/edr/internal/behavior"
	"helios.local/edr/internal/detection"
	"helios.local/edr/schema/events"
)

// snapshotLines uses the same authenticated scope and file format as the registry writer.
func snapshotLines(root, key, tenant, endpoint string) (lines [][]byte, err error) {
	if root == "" || key == "" || !events.ValidUUID(tenant) || !events.ValidUUID(endpoint) {
		return nil, errors.New("detection requires state, storage key, tenant and endpoint")
	}
	seal, err := storageCipher(key)
	if err != nil {
		return nil, err
	}
	store, err := openProtectedStore(filepath.Join(root, tenant, endpoint), endpoint, tenant+"/"+endpoint, [sha256.Size]byte{}, seal, true)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.dir.Close()) }()
	if _, err = store.dir.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	names, err := store.dir.Readdirnames(detection.MaxRecords + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(names) != store.count {
		return nil, errors.New("detection inventory changed")
	}
	lines = make([][]byte, 0, len(names))
	for _, name := range names {
		line, err := store.readStored(name)
		if err != nil {
			return nil, err
		}
		lines = append(lines, line)
	}
	return lines, nil
}

func analyzeStore(root, key, tenant, endpoint string, out io.Writer) error {
	lines, err := snapshotLines(root, key, tenant, endpoint)
	if err != nil {
		return err
	}
	report, err := detection.Evaluate(tenant, endpoint, lines)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}

func behavioralSnapshot(root, key, tenant, endpoint string) (behavior.Dataset, error) {
	lines, err := snapshotLines(root, key, tenant, endpoint)
	if err != nil {
		return behavior.Dataset{}, err
	}
	return behavior.Parse(tenant, endpoint, lines)
}

func analyzeBehavior(root, key, tenant, endpoint, reference, approved string, out io.Writer) error {
	if (reference == "") != (approved == "") {
		return errors.New("supply both baseline directory and approved digest")
	}
	current, err := behavioralSnapshot(root, key, tenant, endpoint)
	if err != nil {
		return err
	}
	if reference == "" {
		return json.NewEncoder(out).Encode(current.Describe())
	}
	base, err := behavioralSnapshot(reference, key, tenant, endpoint)
	if err != nil {
		return err
	}
	report, err := behavior.Compare(base, current, approved)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}
