//go:build linux

// Package delivery drains a live local spool using one bounded sender.
package delivery

import (
	"context"
	"errors"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/transport"
	"helios.local/edr/schema/events"
)

const firstBackoff = 250 * time.Millisecond
const maxBackoff = 5 * time.Second

type Receipt struct {
	Attempts    uint64      `json:"attempts"`
	Unconfirmed uint64      `json:"unconfirmed_attempts"`
	Accepted    uint64      `json:"verified_acknowledgments"`
	Retired     uint64      `json:"durably_retired"`
	Blocked     string      `json:"blocked,omitempty"`
	Initial     spool.Usage `json:"initial"`
	Pending     spool.Usage `json:"pending"`
	Reconciled  bool        `json:"reconciled"`
}

type Drain struct {
	store    *spool.Spool
	sender   transport.Sender
	endpoint string
	wake     chan struct{}
}

func New(store *spool.Spool, sender transport.Sender, endpoint string) *Drain {
	return &Drain{store: store, sender: sender, endpoint: endpoint, wake: make(chan struct{}, 1)}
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

// Run is called by a single worker. Filesystem locks are released across
// network I/O so collection can continue during timeout, backoff and replay.
func (d *Drain) Run(ctx context.Context) (r Receipt) {
	backoff := firstBackoff
	for ctx.Err() == nil {
		id, line, err := d.store.Head()
		if err != nil {
			r.Blocked = "spool_read"
			if errors.Is(err, spool.ErrExpired) {
				r.Blocked = "retention_expired"
			}
			return r
		}
		if id == "" {
			select {
			case <-ctx.Done():
			case <-d.wake:
			}
			continue
		}
		event, err := events.ParseLine(line)
		if err != nil || event.Host.EndpointID != d.endpoint {
			r.Blocked = "endpoint_mismatch"
			return r
		}
		if ctx.Err() != nil {
			return r
		}
		r.Attempts++
		err = d.sender.Send(ctx, line)
		if err == nil {
			r.Accepted++
			if err := d.store.Ack(id); err != nil {
				r.Blocked = "spool_retire"
				return r
			}
			r.Retired++
			backoff = firstBackoff
			continue
		}
		r.Unconfirmed++
		if errors.Is(err, transport.ErrRejected) {
			r.Blocked = "peer_rejected"
			return r
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		backoff = min(2*backoff, maxBackoff)
	}
	return r
}
