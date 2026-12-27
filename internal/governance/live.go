package governance

import (
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"helios.local/edr/schema/events"
)

// Live events are provisional until the complete signed worker receipt is reviewed.
type Signal struct {
	Version     string  `json:"version"`
	Tenant      string  `json:"tenant_id"`
	Endpoint    string  `json:"endpoint_id"`
	Session     string  `json:"session_id"`
	Root        string  `json:"root_task_id"`
	Approval    string  `json:"approval_sha256"`
	Relation    string  `json:"relation"`
	Birth       string  `json:"creation_event_id"`
	ParentBirth string  `json:"parent_creation_event_id,omitempty"`
	Action      string  `json:"action"`
	Bytes       *uint32 `json:"result_bytes,omitempty"`
	Reference   string  `json:"root_policy_comparison,omitempty"`
	Observation
}

type process struct {
	pid           uint32
	born, last    uint64
	birth, parent string
	exited        bool
}

type Stream struct {
	until    int64
	approval Approval
	receipt  Receipt
	proof    Proof
	signer   string
	workers  map[string]*process
	root     string
	executed uint64
	seen     map[string]string
}

func OpenStream(tenant, endpoint string, in Inputs, now time.Time) (*Stream, error) {
	a, r, p, s, err := in.verifyMode(tenant, endpoint, now.Unix(), true)
	if err != nil {
		return nil, err
	}
	if !events.ValidUUID(tenant) || !events.ValidUUID(endpoint) {
		return nil, errors.New("invalid live scope")
	}
	if err := validatePolicy(a.Files, a.Peers); err != nil {
		return nil, err
	}
	var registry Registry
	if err := canonicalJSON(in.Registry, &registry); err != nil {
		return nil, err
	}
	until := a.Until
	for _, entry := range registry.Authorities {
		key, _ := hex.DecodeString(entry.Key)
		if sha(key) == p.Approver || sha(key) == s {
			until = min(until, entry.Until)
		}
	}
	return &Stream{until: until, approval: a, receipt: r, proof: p, signer: s, workers: make(map[string]*process), seen: make(map[string]string)}, nil
}

func (s *Stream) Proof() (Proof, string) { return s.proof, s.signer }

func (s *Stream) Deadline() time.Time { return time.Unix(s.until, 0) }

func (s *Stream) Complete() bool {
	if s.executed == 0 {
		return false
	}
	for _, w := range s.workers {
		if !w.exited {
			return false
		}
	}
	return true
}

func (s *Stream) Observe(line []byte, now time.Time) (*Signal, error) {
	a, r := s.approval, s.receipt
	if now.Unix() < r.Started || now.Unix() >= s.until {
		return nil, errors.New("expired task stream")
	}
	e, err := events.ParseLine(line)
	if err != nil || e.Host.OS != "linux" || e.Host.EndpointID != a.Endpoint || e.SessionID != a.Session {
		return nil, errors.New("invalid live sensor scope")
	}
	ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
	if err != nil {
		return nil, err
	}
	if ns < r.Start {
		return nil, nil
	}
	digest := sha(line)
	if old, ok := s.seen[e.EventID]; ok {
		if old != digest {
			return nil, errors.New("conflicting live event")
		}
		return nil, nil
	}
	if len(s.seen) >= 65536 {
		return nil, errors.New("live event budget exhausted")
	}
	s.seen[e.EventID] = digest
	p := e.Process
	w := s.workers[p.EntityID]
	if e.Type == "process.create" {
		if w != nil {
			return nil, errors.New("duplicate process birth")
		}
		birth := &process{pid: p.PID, born: ns, birth: e.EventID}
		if p.PID == r.PID {
			if s.root != "" || p.EntityID == "" {
				return nil, errors.New("ambiguous root lifetime")
			}
			s.root = p.EntityID
		} else {
			parent := s.workers[p.ParentEntityID]
			if parent == nil {
				return nil, nil
			}
			if parent.exited || p.PPID == nil || *p.PPID != parent.pid || ns <= parent.born || p.EntityID == "" || s.executed == 0 || ns <= s.executed {
				return nil, errors.New("unverified descendant edge")
			}
			birth.parent = parent.birth
		}
		if len(s.workers) >= 1024 {
			return nil, errors.New("worker budget exhausted")
		}
		s.workers[p.EntityID] = birth
		w = birth
	}
	if w == nil {
		if p.PID == r.PID {
			return nil, errors.New("missing root lifetime")
		}
		return nil, nil
	}
	if w.pid != p.PID || w.exited || ns < w.last || e.Type == "process.exit" && ns == w.last {
		return nil, errors.New("inconsistent process timeline")
	}
	w.last = ns
	root := p.EntityID == s.root
	if root && e.Type == "process.exec" {
		if s.executed != 0 || ns <= w.born {
			return nil, errors.New("ambiguous root exec")
		}
		s.executed = ns
	}
	if e.Type == "process.exit" {
		w.exited = true
	}
	if e.Category != "process" && e.File == nil && e.Network == nil && e.FileActivity == nil && e.SocketActivity == nil {
		return nil, nil
	}
	signal := &Signal{Version: "WP-LIVE-1", Tenant: a.Tenant, Endpoint: a.Endpoint, Session: a.Session, Root: a.ID, Approval: r.Approval,
		Birth: w.birth, ParentBirth: w.parent, Action: e.Action, Relation: "worker",
		Observation: Observation{Event: e.EventID, Digest: digest, Type: e.Type, Outcome: e.Outcome, PID: p.PID, NS: ns, Attribution: "provisional_worker", Verdict: "unknown"}}
	if e.SocketActivity != nil {
		signal.Bytes = e.SocketActivity.ResultBytes
	}
	if e.FileActivity != nil {
		signal.Bytes = e.FileActivity.Bytes
	}
	comparison := verdict(Task{Files: a.Files, Peers: a.Peers}, e)
	if !root {
		signal.Relation = "descendant"
		signal.Attribution = "observed_ancestry_only"
		signal.Reference = comparison
	} else if e.Category == "process" || s.executed != 0 && ns > s.executed {
		signal.Task = a.ID
		signal.Verdict = comparison
	} else {
		signal.Attribution = "launch_boundary"
	}
	return signal, nil
}
