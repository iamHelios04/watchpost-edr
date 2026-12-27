// Package detection evaluates versioned rules against one authenticated endpoint snapshot.
package detection

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"helios.local/edr/schema/events"
)

const MaxRecords = 4096
const version = "1"
const window = uint64(time.Minute)

type Rule struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Priority    string `json:"triage_priority"`
	Description string `json:"description"`
}

var (
	execRule         = Rule{"WP-LNX-001", version, "low", "Program executed from a reported temporary path"}
	memoryRule       = Rule{"WP-LNX-002", version, "medium", "Successful memory protection request included both write and execute"}
	credentialRule   = Rule{"WP-LNX-003", version, "medium", "Credential commit observed a transition from nonzero effective UID to zero"}
	connectRule      = Rule{"WP-LNX-004", version, "high", "Temporary-path execution followed by a successful unicast connection within 60 seconds in the same process lifetime"}
	serviceShellRule = Rule{"WP-LNX-005", version, "high", "Shell execution with an observed web-server parent process identity"}
)

type Evidence struct {
	EventID     string `json:"event_id"`
	Source      string `json:"source"`
	MonotonicNS string `json:"monotonic_ns"`
	ObservedAt  string `json:"observed_at"`
}
type Finding struct {
	ID       string     `json:"finding_id"`
	Rule     Rule       `json:"rule"`
	Session  string     `json:"session_id"`
	PID      uint32     `json:"pid"`
	Evidence []Evidence `json:"evidence"`
}
type Report struct {
	Version         string         `json:"report_version"`
	Rules           []Rule         `json:"rules_evaluated"`
	Tenant          string         `json:"tenant_id"`
	Endpoint        string         `json:"endpoint_id"`
	Events          int            `json:"unique_events"`
	Duplicates      int            `json:"identical_retries"`
	Types           map[string]int `json:"events_by_type"`
	MissingFilename int            `json:"execs_without_filename"`
	MissingIdentity int            `json:"exec_or_connect_without_process_identity"`
	Continuity      string         `json:"capture_continuity"`
	Findings        []Finding      `json:"findings"`
}

type observation struct {
	event events.Event
	ns    uint64
}

func temporaryExec(e events.Event) bool {
	f := e.Process.ExecFilename
	return e.Type == "process.exec" && path.Clean(f) == f && (strings.HasPrefix(f, "/tmp/") || strings.HasPrefix(f, "/var/tmp/") || strings.HasPrefix(f, "/dev/shm/"))
}

func webServer(f string) bool {
	switch f {
	case "/usr/sbin/nginx", "/usr/sbin/apache2", "/usr/sbin/httpd":
		return true
	}
	return false
}

func shell(f string) bool {
	switch f {
	case "/bin/sh", "/bin/bash", "/bin/dash", "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/dash":
		return true
	}
	return false
}

func (r *Report) emit(rule Rule, obs ...observation) {
	last := obs[len(obs)-1].event
	parts := []string{r.Version, r.Tenant, r.Endpoint, rule.ID, rule.Version, last.SessionID}
	f := Finding{Rule: rule, Session: last.SessionID, PID: last.Process.PID}
	for _, o := range obs {
		e := o.event
		parts = append(parts, e.EventID)
		f.Evidence = append(f.Evidence, Evidence{e.EventID, e.Source, e.Time.MonotonicNS, e.ObservedAt})
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	f.ID = hex.EncodeToString(sum[:])
	r.Findings = append(r.Findings, f)
}

// Evaluate fails the entire snapshot on invalid, conflicting or out-of-scope evidence.
// The caller supplies tenant and endpoint from trusted storage, never from a JSON label.
func Evaluate(tenant, endpoint string, lines [][]byte) (Report, error) {
	if !events.ValidUUID(tenant) || !events.ValidUUID(endpoint) || len(lines) > MaxRecords {
		return Report{}, errors.New("invalid detection scope or record limit")
	}
	r := Report{Version: version, Rules: []Rule{execRule, memoryRule, credentialRule, connectRule, serviceShellRule}, Tenant: tenant, Endpoint: endpoint, Types: map[string]int{}, Continuity: "unknown", Findings: []Finding{}}
	seen := map[string][]byte{}
	obs := make([]observation, 0, len(lines))
	for _, line := range lines {
		e, err := events.ParseLine(line)
		if err != nil || e.Host.EndpointID != endpoint {
			return Report{}, errors.New("invalid or out-of-scope evidence")
		}
		if prev, ok := seen[e.EventID]; ok {
			if !bytes.Equal(prev, line) {
				return Report{}, errors.New("conflicting evidence ID")
			}
			r.Duplicates++
			continue
		}
		seen[e.EventID] = line
		ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
		if err != nil {
			return Report{}, err
		}
		obs = append(obs, observation{e, ns})
		r.Types[e.Type]++
		if e.Type == "process.exec" && e.Process.ExecFilename == "" {
			r.MissingFilename++
		}
		if (e.Type == "process.exec" || e.Type == "network.connect") && e.Process.EntityID == "" {
			r.MissingIdentity++
		}
	}
	r.Events = len(obs)
	sort.Slice(obs, func(i, j int) bool {
		a, b := obs[i], obs[j]
		if a.event.SessionID != b.event.SessionID {
			return a.event.SessionID < b.event.SessionID
		}
		if a.ns != b.ns {
			return a.ns < b.ns
		}
		return a.event.EventID < b.event.EventID
	})
	recent := map[uint32]observation{}
	var session string
	for len(obs) > 0 {
		first := obs[0]
		if session != first.event.SessionID {
			clear(recent)
			session = first.event.SessionID
		}
		n := 1
		for n < len(obs) && obs[n].event.SessionID == session && obs[n].ns == first.ns {
			n++
		}
		group := obs[:n]
		// Equal capture times have no verified order. An image change or
		// termination invalidates the prior image before evaluating this group.
		changes := map[uint32]int{}
		for _, o := range group {
			switch o.event.Type {
			case "process.exec", "process.create", "process.exit":
				pid := o.event.Process.PID
				changes[pid]++
				delete(recent, pid)
			}
		}
		for _, o := range group {
			r.evaluateOne(o, recent)
		}
		for _, o := range group {
			p := o.event.Process
			if changes[p.PID] == 1 && o.event.Type == "process.exec" && p.EntityID != "" && (temporaryExec(o.event) || webServer(p.ExecFilename)) {
				recent[p.PID] = o
			}
		}
		obs = obs[n:]
	}
	return r, nil
}

func (r *Report) evaluateOne(o observation, recent map[uint32]observation) {
	e := o.event
	switch e.Type {
	case "process.exec":
		if temporaryExec(e) {
			r.emit(execRule, o)
		}
		p := e.Process
		if shell(p.ExecFilename) && p.PPID != nil && *p.PPID != p.PID && p.ParentEntityID != "" {
			parent, ok := recent[*p.PPID]
			if ok && parent.event.Process.EntityID == p.ParentEntityID && webServer(parent.event.Process.ExecFilename) {
				r.emit(serviceShellRule, parent, o)
			}
		}
	case "memory.protect":
		if *e.Memory.RequestedProtection&6 == 6 {
			r.emit(memoryRule, o)
		}
	case "process.credential_commit":
		if *e.Credentials.Before.EffectiveUID != 0 && *e.Credentials.Next.EffectiveUID == 0 {
			r.emit(credentialRule, o)
		}
	case "network.connect":
		prev, ok := recent[e.Process.PID]
		if !ok || !temporaryExec(prev.event) || e.Process.EntityID != prev.event.Process.EntityID || o.ns-prev.ns > window {
			return
		}
		addr, err := netip.ParseAddr(e.Network.PeerAddress)
		if err == nil && addr.Unmap().IsGlobalUnicast() {
			r.emit(connectRule, prev, o)
		}
	}
}
