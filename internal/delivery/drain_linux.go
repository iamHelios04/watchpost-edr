//go:build linux

// Package delivery drains a live local spool using one bounded sender.
package delivery

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync/atomic"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/transport"
)

const firstBackoff = 250 * time.Millisecond
const maxBackoff = 5 * time.Second

type Receipt struct {
	RetiredByType map[string]uint64   `json:"retired_by_type,omitempty"`
	History       *spool.HistoryStats `json:"history,omitempty"`
	Attempts      uint64              `json:"attempts"`
	Unconfirmed   uint64              `json:"unconfirmed_attempts"`
	Accepted      uint64              `json:"verified_acknowledgments"`
	Retired       uint64              `json:"durably_retired"`
	Blocked       string              `json:"blocked,omitempty"`
	Initial       spool.Usage         `json:"initial"`
	Pending       spool.Usage         `json:"pending"`
	Reconciled    bool                `json:"reconciled"`
}

type Drain struct {
	state    atomic.Uint32
	history  *spool.History
	store    *spool.Spool
	sender   transport.Sender
	endpoint string
	wake     chan struct{}
}

func New(store *spool.Spool, sender transport.Sender, endpoint string) *Drain {
	return &Drain{store: store, sender: sender, endpoint: endpoint, wake: make(chan struct{}, 1)}
}

// NewWithHistory keeps the optional local history outside the live queue.
func NewWithHistory(store *spool.Spool, sender transport.Sender, endpoint string, history *spool.History) *Drain {
	d := New(store, sender, endpoint)
	d.history = history
	return d
}

func (d *Drain) Append(line []byte, now time.Time) error {
	if err := d.store.Append(line, now); err != nil {
		return err
	}
	select {
	case d.wake <- struct{}{}:
	default:
	}
	return nil
}

const (
	deliveryStarting uint32 = iota
	deliveryIdle
	deliverySending
	deliveryRetry
	deliveryBlocked
	deliveryStopped
)

// State never consults a service-controlled string or waits on the spool.
func (d *Drain) State() string {
	switch d.state.Load() {
	case deliveryIdle:
		return "idle"
	case deliverySending:
		return "sending"
	case deliveryRetry:
		return "retrying"
	case deliveryBlocked:
		return "blocked"
	case deliveryStopped:
		return "stopped"
	default:
		return "starting"
	}
}

// Run is called by a single worker. Filesystem locks are released across
// network I/O so collection can continue during timeout, backoff and replay.
func (d *Drain) Run(ctx context.Context) (r Receipt) {
	defer func() {
		if r.Blocked != "" {
			d.state.Store(deliveryBlocked)
		} else {
			d.state.Store(deliveryStopped)
		}
	}()
	var maintenance <-chan time.Time
	if d.history != nil {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		maintenance = ticker.C
		defer func() { stats := d.history.Stats(); r.History = &stats }()
	}
	var nextPrune time.Time
	backoff := firstBackoff
	for ctx.Err() == nil {
		if now := time.Now(); d.history != nil && !now.Before(nextPrune) {
			if err := d.history.Prune(now); err != nil {
				r.Blocked = "history_prune"
				return r
			}
			nextPrune = now.Add(time.Minute)
		}
		event, line, err := d.store.HeadEvent()
		id := event.EventID
		if err != nil {
			r.Blocked = "spool_read"
			if errors.Is(err, spool.ErrExpired) {
				r.Blocked = "retention_expired"
			}
			return r
		}
		if id == "" {
			d.state.Store(deliveryIdle)
			select {
			case <-ctx.Done():
			case <-d.wake:
			case <-maintenance:
				nextPrune = time.Time{}
			}
			continue
		}
		if event.Host.EndpointID != d.endpoint {
			r.Blocked = "endpoint_mismatch"
			return r
		}
		if ctx.Err() != nil {
			return r
		}
		if backoff == firstBackoff {
			d.state.Store(deliverySending)
		}
		r.Attempts++
		err = d.sender.Send(ctx, line)
		if err == nil {
			r.Accepted++
			if d.history != nil {
				if err := d.history.Retain(d.store, event, time.Now()); err != nil {
					r.Blocked = "history_write"
					return r
				}
			}
			if err := d.store.AckExact(id, line); err != nil {
				r.Blocked = "spool_retire"
				return r
			}
			r.Retired++
			if r.RetiredByType == nil {
				r.RetiredByType = make(map[string]uint64)
			}
			r.RetiredByType[event.Type]++
			d.state.Store(deliverySending)
			backoff = firstBackoff
			continue
		}
		r.Unconfirmed++
		d.state.Store(deliveryRetry)
		if errors.Is(err, transport.ErrRejected) {
			r.Blocked = "peer_rejected"
			return r
		}
		// Spread reconnect attempts while retaining the upper bound.
		floor := backoff / 2
		timer := time.NewTimer(floor + rand.N(backoff-floor))
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		backoff = min(2*backoff, maxBackoff)
	}
	return r
}
