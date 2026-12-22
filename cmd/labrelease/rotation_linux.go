package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/schema/events"
)

// Service rotation consumes only the manager's credential files. The
// operator stages both keys and keeps both until the final receipt.
func rotateServiceKey(kind, endpoint string) error {
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if !events.ValidUUID(endpoint) || !filepath.IsAbs(credentials) || (kind != "spool" && kind != "history") {
		return errors.New("invalid service rotation scope")
	}
	previous, err := input(filepath.Join(credentials, "previous.key"), 32)
	if err != nil {
		return err
	}
	defer clear(previous)
	next, err := input(filepath.Join(credentials, "current.key"), 32)
	if err != nil {
		return err
	}
	defer clear(next)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	path := filepath.Join("/var/lib/helios-lab-"+kind, endpoint)
	count, err := spool.RotateEndpoint(ctx, path, previous, next, endpoint, kind == "history")
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(struct {
		Store   string `json:"store"`
		Rotated int    `json:"rotated_records"`
		State   string `json:"state"`
	}{kind, count, "complete"})
}

// pruneHistory never opens the delivery queue. An active service holds the
// history lock and performs its own maintenance.
func pruneHistory(endpoint string) (err error) {
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if !events.ValidUUID(endpoint) || !filepath.IsAbs(credentials) {
		return errors.New("invalid history maintenance scope")
	}
	key, err := input(filepath.Join(credentials, "history.key"), 32)
	if err != nil {
		return err
	}
	defer clear(key)
	h, err := spool.OpenHistory(filepath.Join("/var/lib/helios-lab-history", endpoint), key, endpoint, 0)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"maintenance": "busy"})
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, h.Close()) }()
	if err = h.Prune(time.Now()); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(h.Stats())
}
