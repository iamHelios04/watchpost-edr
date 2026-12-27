// Package investigation builds offline, read-only investigations from authenticated evidence.
package investigation

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"helios.local/edr/internal/behavior"
	"helios.local/edr/internal/detection"
	"helios.local/edr/internal/spool"
	"helios.local/edr/schema/events"
)

const contextLimit = 200
const contextWindow = uint64(time.Minute)

type Selection struct {
	ID          string   `json:"finding_id"`
	Layer       int      `json:"layer"`
	Name        string   `json:"rule_or_model"`
	Version     string   `json:"version"`
	Description string   `json:"description"`
	Session     string   `json:"session_id"`
	Trigger     string   `json:"trigger_id"`
	Evidence    []string `json:"evidence_ids"`
	Priority    string   `json:"triage_priority,omitempty"`
	Observed    *int     `json:"observed,omitempty"`
	Threshold   *int     `json:"threshold,omitempty"`
}

func RuleFinding(report detection.Report, id string) (Selection, error) {
	for _, f := range report.Findings {
		if f.ID != id {
			continue
		}
		var ids []string
		for _, ev := range f.Evidence {
			ids = append(ids, ev.EventID)
		}
		if len(ids) == 0 {
			break
		}
		return Selection{ID: id, Layer: 3, Name: f.Rule.ID, Version: f.Rule.Version, Description: f.Rule.Description, Priority: f.Rule.Priority, Session: f.Session, Trigger: ids[len(ids)-1], Evidence: ids}, nil
	}
	return Selection{}, errors.New("finding unavailable in this snapshot")
}
func BehavioralFinding(report behavior.Report, id string) (Selection, error) {
	for _, f := range report.Findings {
		if f.ID == id {
			return Selection{ID: id, Layer: 4, Name: f.Model, Version: report.Version, Description: f.Reason, Observed: &f.Observed, Threshold: &f.Threshold, Session: f.Session, Trigger: f.Trigger, Evidence: f.Evidence}, nil
		}
	}
	return RuleFinding(report.Rules, id)
}

type Row struct {
	ID       string `json:"event_id"`
	Type     string `json:"type"`
	Outcome  string `json:"outcome"`
	PID      uint32 `json:"pid"`
	Subject  string `json:"subject,omitempty"`
	Reason   string `json:"included_as"`
	Capture  string `json:"monotonic_ns"`
	Received string `json:"observed_at"`
	Digest   string `json:"sha256"`
	Original string `json:"original_json_line"`
}
type Case struct {
	Version         string                `json:"case_version"`
	Snapshot        behavior.Description  `json:"snapshot"`
	Baseline        *behavior.Description `json:"baseline,omitempty"`
	Finding         Selection             `json:"finding"`
	Ancestry        spool.Lineage         `json:"trigger_ancestry"`
	Continuity      string                `json:"capture_continuity"`
	MissingIdentity int                   `json:"direct_events_without_process_identity"`
	Omitted         int                   `json:"context_events_omitted"`
	Timeline        []Row                 `json:"timeline"`
}
type item struct {
	e    events.Event
	line []byte
	ns   uint64
}
type processKey struct {
	pid    uint32
	entity string
}

func subject(e events.Event) string {
	switch {
	case e.Process.ExecFilename != "":
		return e.Process.ExecFilename
	case e.Network != nil:
		return netip.AddrPortFrom(netip.MustParseAddr(e.Network.PeerAddress), e.Network.PeerPort).String()
	case e.File != nil:
		return "inode " + e.File.Inode + " · " + e.File.Access
	default:
		return e.Process.Name
	}
}

// Build expects lines already authenticated for the snapshot and a finding
// reproduced from the same evidence. Keep exact source bytes for inspection.
func Build(snapshot behavior.Description, baseline *behavior.Description, f Selection, lines [][]byte) (Case, error) {
	if len(lines) > detection.MaxRecords || !events.ValidUUID(snapshot.Tenant) || !events.ValidUUID(snapshot.Endpoint) {
		return Case{}, errors.New("invalid investigation scope")
	}
	out := Case{Version: "1", Snapshot: snapshot, Baseline: baseline, Finding: f, Continuity: "unknown"}
	var items []item
	var history []events.Event
	byID := map[string]item{}
	for _, line := range lines {
		e, err := events.ParseLine(line)
		if err != nil || e.Host.EndpointID != snapshot.Endpoint {
			return Case{}, errors.New("invalid investigation evidence")
		}
		if e.SessionID != f.Session {
			continue
		}
		if _, ok := byID[e.EventID]; ok {
			return Case{}, errors.New("duplicate snapshot record")
		}
		ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
		if err != nil {
			return Case{}, err
		}
		it := item{e, line, ns}
		items = append(items, it)
		byID[e.EventID] = it
		history = append(history, e)
	}
	why := map[string]string{}
	processes := map[processKey]bool{}
	for _, id := range f.Evidence {
		it, ok := byID[id]
		if !ok {
			return Case{}, errors.New("finding references missing evidence")
		}
		why[id] = "finding evidence"
		p := it.e.Process
		if p.EntityID != "" {
			processes[processKey{p.PID, p.EntityID}] = true
		} else {
			out.MissingIdentity++
		}
	}
	trigger, ok := byID[f.Trigger]
	if !ok || why[f.Trigger] == "" {
		return Case{}, errors.New("missing trigger")
	}
	why[f.Trigger] = "trigger"
	out.Ancestry = spool.SnapshotLineage(trigger.e, history)
	for _, o := range out.Ancestry.Observations {
		if why[o.EventID] == "" {
			why[o.EventID] = "ancestry evidence"
		}
	}
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.ns != b.ns {
			return a.ns < b.ns
		}
		return a.e.EventID < b.e.EventID
	})
	var added int
	for _, it := range items {
		e := it.e
		reason := why[e.EventID]
		if reason == "" {
			distance := max(it.ns, trigger.ns) - min(it.ns, trigger.ns)
			if distance > contextWindow || !processes[processKey{e.Process.PID, e.Process.EntityID}] {
				continue
			}
			if added >= contextLimit {
				out.Omitted++
				continue
			}
			added++
			reason = "same process context"
		}
		sum := sha256.Sum256(it.line)
		out.Timeline = append(out.Timeline, Row{e.EventID, e.Type, e.Outcome, e.Process.PID, subject(e), reason, e.Time.MonotonicNS, e.ObservedAt, hex.EncodeToString(sum[:]), string(it.line)})
	}
	return out, nil
}
