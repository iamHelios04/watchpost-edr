package spool

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"sort"
	"time"

	"helios.local/edr/schema/events"
)

// History is a separate rolling store. Its entries never enter the delivery
// queue. Use one owner at a time, including for offline queries.
type History struct {
	store    *Spool
	endpoint string
	stats    HistoryStats
}

type HistoryStats struct {
	Retained     uint64 `json:"retained"`
	Expired      uint64 `json:"expired"`
	Evicted      uint64 `json:"evicted"`
	TooOld       uint64 `json:"too_old"`
	Unidentified uint64 `json:"unidentified"`
	Pending      Usage  `json:"stored"`
}

// Use a domain-specific key so using a delivery directory by mistake cannot
// authenticate and evict its pending records.
func OpenHistory(path string, key []byte, endpoint string, reserve int64) (*History, error) {
	if len(key) != 32 || !events.ValidUUID(endpoint) {
		return nil, errors.New("invalid history credentials or endpoint")
	}
	derived := historyKey(key, endpoint)
	defer clear(derived)
	s, err := Open(path, derived, Limits{Records: 4096, Bytes: 8 << 20, Age: 24 * time.Hour, ReserveBytes: reserve})
	if err != nil {
		return nil, err
	}
	return &History{store: s, endpoint: endpoint}, nil
}

func (h *History) Close() error { return h.store.Close() }
func (h *History) Stats() HistoryStats {
	stats := h.stats
	stats.Pending = h.store.Usage()
	return stats
}

// Prune removes only authenticated history, oldest first. The source queue
// has independent retention and cannot be expired by this operation.
func (h *History) Prune(now time.Time) error {
	s := h.store
	for s.order.Len() > 0 {
		id := s.order.ids[0]
		age := now.Sub(s.entries[id].when)
		if age < 0 {
			return errors.New("history clock regression")
		}
		if age < s.limits.Age {
			break
		}
		if err := s.Ack(id); err != nil {
			return err
		}
		h.stats.Expired++
	}
	return nil
}

// Retain copies only identified, minimized lifecycle rows. Keep the original
// authenticated enqueue time even after an outage or interrupted retirement.
func (h *History) Retain(source *Spool, e events.Event, now time.Time) error {
	switch e.Type {
	case "process.create", "process.exec", "process.exit", "process.parent_snapshot":
	default:
		return nil
	}
	if e.Host.EndpointID != h.endpoint || e.User != nil || e.Process.Name != "" || e.Process.ExecFilename != "" {
		return errors.New("unexpected history scope or sensitive process data")
	}
	if e.Process.EntityID == "" {
		h.stats.Unidentified++
		return nil
	}
	source.mu.Lock()
	original, ok := source.entries[e.EventID]
	source.mu.Unlock()
	if !ok || original.when.After(now) {
		return errors.New("history source time unavailable")
	}
	s := h.store
	if now.Sub(original.when) >= s.limits.Age {
		h.stats.TooOld++
		return nil
	}
	line, err := e.Line()
	if err != nil {
		return err
	}
	if _, exists := s.entries[e.EventID]; exists {
		return s.Append(line, original.when)
	}
	size := int64(len(line) + s.sealer.Overhead())
	for len(s.entries) >= s.limits.Records || size > s.limits.Bytes-s.used {
		if s.order.Len() == 0 {
			return ErrFull
		}
		id := s.order.ids[0]
		if original.when.Before(s.entries[id].when) {
			h.stats.TooOld++
			return nil
		}
		if err := s.Ack(id); err != nil {
			return err
		}
		h.stats.Evicted++
	}
	if err := s.Append(line, original.when); err != nil {
		return err
	}
	h.stats.Retained++
	return nil
}

func (h *History) Lineage(ctx context.Context, id string) (Lineage, error) {
	if err := h.Prune(time.Now()); err != nil {
		return Lineage{}, err
	}
	return h.store.Lineage(ctx, id)
}

// ParentSample records only the relationship observed at a creation or exec.
// A change is bounded by two samples, never assigned a synthetic event time.
type ParentSample struct {
	Observation
	Relation string `json:"relation"`
}

type ParentHistory struct {
	Session string         `json:"session_id"`
	Samples []ParentSample `json:"samples"`
}

// Parents uses an event as an anchor. Later observations from the same
// session are included. Tied timestamps have no established ordering.
func (h *History) Parents(ctx context.Context, id string) (ParentHistory, error) {
	if err := ctx.Err(); err != nil {
		return ParentHistory{}, err
	}
	if err := h.Prune(time.Now()); err != nil {
		return ParentHistory{}, err
	}
	entry, ok := h.store.entries[id]
	if !ok {
		return ParentHistory{}, errors.New("history anchor unavailable")
	}
	line, err := h.store.read(id, entry)
	if err != nil {
		return ParentHistory{}, err
	}
	anchor, err := events.ParseLine(line)
	if err != nil || anchor.Host.EndpointID != h.endpoint || anchor.Process.EntityID == "" {
		return ParentHistory{}, errors.New("invalid history anchor")
	}
	result := ParentHistory{Session: anchor.SessionID, Samples: []ParentSample{}}
	err = h.store.replay(time.Now, func(line []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		e, err := events.ParseLine(line)
		if err != nil {
			return err
		}
		if e.Host.EndpointID != h.endpoint || e.SessionID != anchor.SessionID || e.Process.EntityID != anchor.Process.EntityID {
			return nil
		}
		if e.Process.PID != anchor.Process.PID {
			return errors.New("inconsistent process history")
		}
		if e.Type == "process.create" || e.Type == "process.exec" || e.Type == "process.parent_snapshot" {
			result.Samples = append(result.Samples, ParentSample{Observation: observation(e)})
		}
		return nil
	})
	if err != nil {
		return ParentHistory{}, err
	}
	rows := result.Samples
	sort.Slice(rows, func(i, j int) bool {
		ti, tj := rows[i].timeNS(), rows[j].timeNS()
		if ti == tj {
			return rows[i].EventID < rows[j].EventID
		}
		return ti < tj
	})
	var previous *ParentSample
	for i := range rows {
		row := &rows[i]
		tied := (i > 0 && rows[i-1].timeNS() == row.timeNS()) || (i+1 < len(rows) && rows[i+1].timeNS() == row.timeNS())
		switch {
		case tied:
			row.Relation = "ambiguous_time"
			previous = nil
			continue
		case row.Parent == "" || row.PPID == 0:
			row.Relation = "parent_unavailable"
			previous = nil
			continue
		case row.Parent == row.Entity || row.PPID == row.PID:
			return ParentHistory{}, errors.New("self-parent relationship")
		case previous == nil:
			row.Relation = "observed"
		case previous.Parent != row.Parent:
			row.Relation = "different_parent_observed"
		case previous.PPID != row.PPID:
			return ParentHistory{}, errors.New("inconsistent parent identity")
		default:
			row.Relation = "same_parent_observed"
		}
		previous = row
	}
	return result, nil
}

func historyKey(key []byte, endpoint string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("HELIOS lab process history v1\x00" + endpoint))
	return mac.Sum(nil)
}

// RotateEndpoint binds a named service store to its expected endpoint before
// changing any record. Hold the same lock through final new-key-only reads.
func RotateEndpoint(ctx context.Context, path string, previous, next []byte, endpoint string, history bool) (count int, err error) {
	if !events.ValidUUID(endpoint) || len(previous) != 32 || len(next) != 32 || hmac.Equal(previous, next) {
		return 0, errors.New("invalid rotation credentials or scope")
	}
	limits := Limits{Records: MaxRecords, Bytes: MaxBytes, Age: 7 * 24 * time.Hour}
	if history {
		previous = historyKey(previous, endpoint)
		next = historyKey(next, endpoint)
		defer clear(previous)
		defer clear(next)
	}
	old, err := newSealer(previous)
	if err != nil {
		return 0, err
	}
	s, err := open(path, next, limits, old)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	for id, entry := range s.entries {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		line, err := s.read(id, entry)
		if err != nil {
			return 0, err
		}
		event, err := events.ParseLine(line)
		if err != nil || event.Host.EndpointID != endpoint {
			return 0, errors.New("unexpected endpoint during rotation")
		}
	}
	count, err = s.reencrypt(ctx, nil)
	if err != nil {
		return count, err
	}
	s.previous = nil
	for id, entry := range s.entries {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		if _, err := s.read(id, entry); err != nil {
			return count, err
		}
	}
	return count, nil
}

// Timeline correlates an exact boot-scoped entity across collector restarts.
// Session boundaries remain explicit. There is no inference across a gap.
func (h *History) Timeline(ctx context.Context, id string) ([]SessionObservation, error) {
	now := time.Now()
	if err := h.Prune(now); err != nil {
		return nil, err
	}
	entry, ok := h.store.entries[id]
	if !ok {
		return nil, errors.New("history anchor unavailable")
	}
	raw, err := h.store.read(id, entry)
	if err != nil {
		return nil, err
	}
	anchor, err := events.ParseLine(raw)
	if err != nil || anchor.Host.EndpointID != h.endpoint || anchor.Process.EntityID == "" {
		return nil, errors.New("invalid history anchor")
	}
	rows := []SessionObservation{}
	err = h.store.Replay(now, func(line []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		e, err := events.ParseLine(line)
		if err != nil {
			return err
		}
		if e.Host.EndpointID != h.endpoint {
			return errors.New("history endpoint mismatch")
		}
		if e.Process.EntityID == anchor.Process.EntityID {
			if e.Process.PID != anchor.Process.PID {
				return errors.New("history identity conflict")
			}
			rows = append(rows, SessionObservation{Observation: observation(e), Session: e.SessionID})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].timeNS() < rows[j].timeNS() })
	for i := range rows {
		if i > 0 {
			rows[i].Boundary = rows[i-1].Session != rows[i].Session
		}
		rows[i].Ambiguous = (i > 0 && rows[i-1].timeNS() == rows[i].timeNS()) || (i+1 < len(rows) && rows[i+1].timeNS() == rows[i].timeNS())
	}
	return rows, nil
}

type SessionObservation struct {
	Observation
	Session   string `json:"session_id"`
	Boundary  bool   `json:"session_boundary"`
	Ambiguous bool   `json:"ambiguous_time"`
}
