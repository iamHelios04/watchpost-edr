package spool

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"time"

	"helios.local/edr/schema/events"
)

type Observation struct {
	EventID string `json:"event_id"`
	Entity  string `json:"entity_id"`
	PID     uint32 `json:"pid"`
	Parent  string `json:"parent_entity_id,omitempty"`
	PPID    uint32 `json:"ppid,omitempty"`
	Capture string `json:"monotonic_ns"`
	Kind    string `json:"type"`
}

type Lineage struct {
	Session      string        `json:"session_id"`
	Observations []Observation `json:"observations"`
	Stop         string        `json:"stop"`
}

func observation(e events.Event) Observation {
	o := Observation{EventID: e.EventID, Entity: e.Process.EntityID, PID: e.Process.PID, Parent: e.Process.ParentEntityID, Capture: e.Time.MonotonicNS, Kind: e.Type}
	if e.Process.PPID != nil {
		o.PPID = *e.Process.PPID
	}
	return o
}

func (o Observation) timeNS() uint64 {
	// ParseLine requires a canonical uint64 monotonic time.
	n, _ := strconv.ParseUint(o.Capture, 10, 64)
	return n
}

// Lineage reconstructs a bounded chain of earlier observations from retained
// authenticated rows. It never infers a parent from a PID or crosses a session.
// Like Replay, the caller must hold exclusive use of the spool.
func (s *Spool) Lineage(ctx context.Context, id string) (Lineage, error) {
	entry, ok := s.entries[id]
	if !ok {
		return Lineage{}, errors.New("event unavailable")
	}
	if now := time.Now(); entry.when.After(now) || now.Sub(entry.when) >= s.limits.Age {
		return Lineage{}, ErrExpired
	}
	raw, err := s.read(id, entry)
	if err != nil {
		return Lineage{}, err
	}
	origin, err := events.ParseLine(raw)
	if err != nil || origin.Host.EndpointID == "" || origin.Process.EntityID == "" || (origin.Type != "process.exec" && origin.Type != "process.create" && origin.Type != "process.parent_snapshot") {
		return Lineage{}, errors.New("expected identified exec or creation")
	}
	history := make(map[string][]Observation)
	err = s.Replay(time.Now(), func(line []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		e, err := events.ParseLine(line)
		if err != nil {
			return err
		}
		if e.Host.EndpointID == origin.Host.EndpointID && e.SessionID == origin.SessionID && e.Process.EntityID != "" {
			switch e.Type {
			case "process.create", "process.exec", "process.exit", "process.parent_snapshot":
				history[e.Process.EntityID] = append(history[e.Process.EntityID], observation(e))
			}
		}
		return nil
	})
	if err != nil {
		return Lineage{}, err
	}
	return trace(origin.SessionID, observation(origin), history), nil
}

func trace(session string, start Observation, history map[string][]Observation) Lineage {
	result := Lineage{Session: session, Observations: []Observation{start}}
	seen := map[string]bool{start.Entity: true}
	cur := start
	for {
		if cur.Parent == "" {
			result.Stop = "parent_unavailable"
			break
		}
		if len(result.Observations) >= 64 {
			result.Stop = "depth_limit"
			break
		}
		if seen[cur.Parent] {
			result.Stop = "cycle"
			break
		}
		rows := history[cur.Parent]
		sort.Slice(rows, func(i, j int) bool { return rows[i].timeNS() < rows[j].timeNS() })
		n := sort.Search(len(rows), func(i int) bool { return rows[i].timeNS() > cur.timeNS() })
		if n == 0 {
			result.Stop = "no_prior_observation"
			break
		}
		prior := rows[n-1]
		if prior.timeNS() == cur.timeNS() || (n > 1 && rows[n-2].timeNS() == prior.timeNS()) {
			result.Stop = "ambiguous_time"
			break
		}
		if prior.PID != cur.PPID || prior.Kind == "process.exit" {
			result.Stop = "inconsistent_history"
			break
		}
		seen[prior.Entity] = true
		result.Observations = append(result.Observations, prior)
		cur = prior
	}
	return result
}

// SnapshotLineage applies the spool's relationship checks to already validated
// evidence. For an activity event, start at the most recent process observation
// at or before capture. Tied or inconsistent observations leave the origin open.
func SnapshotLineage(origin events.Event, snapshot []events.Event) Lineage {
	result := Lineage{Session: origin.SessionID, Observations: []Observation{}, Stop: "process_identity_unavailable"}
	if origin.Process.EntityID == "" {
		return result
	}
	history := map[string][]Observation{}
	var latest Observation
	tie := false
	trigger := observation(origin)
	for _, e := range snapshot {
		if e.Host.EndpointID != origin.Host.EndpointID || e.SessionID != origin.SessionID || e.Process.EntityID == "" {
			continue
		}
		switch e.Type {
		case "process.exec", "process.create", "process.exit", "process.parent_snapshot":
		default:
			continue
		}
		o := observation(e)
		history[o.Entity] = append(history[o.Entity], o)
		if o.Entity != trigger.Entity || o.timeNS() > trigger.timeNS() {
			continue
		}
		switch {
		case latest.EventID == "" || o.timeNS() > latest.timeNS():
			latest = o
			tie = false
		case o.timeNS() == latest.timeNS():
			tie = true
		}
	}
	if latest.EventID == "" {
		result.Stop = "no_prior_observation"
		return result
	}
	if tie || latest.timeNS() == trigger.timeNS() && latest.EventID != trigger.EventID {
		result.Stop = "ambiguous_time"
		return result
	}
	if latest.PID != trigger.PID || latest.Kind == "process.exit" {
		result.Stop = "inconsistent_history"
		return result
	}
	return trace(origin.SessionID, latest, history)
}
