// Package governance correlates signed task declarations with authenticated
// Linux endpoint observations. It issues no endpoint instructions.
package governance

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strconv"

	"helios.local/edr/internal/behavior"
	"helios.local/edr/schema/events"
)

const (
	Version     = "WP-TASK-1"
	MaxManifest = 128 << 10
)

type Declaration struct {
	Version  string `json:"version"`
	Tenant   string `json:"tenant_id"`
	Endpoint string `json:"endpoint_id"`
	Session  string `json:"session_id"`
	Snapshot string `json:"dataset_sha256"`
	Tasks    []Task `json:"tasks"`
}

type Task struct {
	ID     string `json:"task_id"`
	PID    uint32 `json:"pid"`
	Entity string `json:"process_entity_id"`
	Start  uint64 `json:"start_ns,string"`
	End    uint64 `json:"end_ns,string"`
	Files  []File `json:"allowed_file_access"`
	Peers  []Peer `json:"allowed_connect_peers"`
}

type File struct {
	Major  uint32 `json:"device_major"`
	Minor  uint32 `json:"device_minor"`
	Inode  string `json:"inode"`
	Access string `json:"access"`
}

type Peer struct {
	Address string `json:"address"`
	Port    uint16 `json:"port"`
	Scope   uint32 `json:"scope_id"`
}

type Window struct {
	ID     string `json:"task_id"`
	PID    uint32 `json:"pid"`
	Entity string `json:"process_entity_id"`
	Start  uint64 `json:"start_ns,string"`
	End    uint64 `json:"end_ns,string"`
}

type Observation struct {
	Event       string `json:"event_id"`
	Digest      string `json:"event_sha256"`
	Type        string `json:"event_type"`
	Outcome     string `json:"outcome"`
	PID         uint32 `json:"pid"`
	NS          uint64 `json:"monotonic_ns,string"`
	Task        string `json:"task_id,omitempty"`
	Attribution string `json:"attribution"`
	Verdict     string `json:"scope_verdict"`
}

type Report struct {
	Version      string               `json:"version"`
	Snapshot     behavior.Description `json:"snapshot"`
	Session      string               `json:"session_id"`
	Manifest     string               `json:"declaration_sha256"`
	Signer       string               `json:"signer_sha256"`
	Continuity   string               `json:"capture_continuity"`
	Tasks        []Window             `json:"tasks"`
	Observations []Observation        `json:"observations"`
}

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func parse(raw, key, signature []byte) (Declaration, error) {
	var d Declaration
	// The versioned canonical schema is also a signature-purpose marker.
	if len(raw) > MaxManifest || len(key) != ed25519.PublicKeySize ||
		!ed25519.Verify(ed25519.PublicKey(key), raw, signature) {
		return d, errors.New("invalid task declaration signature or size")
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return d, errors.New("invalid task declaration encoding")
	}
	canonical, err := json.Marshal(d)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return d, errors.New("task declaration is not in canonical field order and encoding")
	}
	if d.Version != Version || !events.ValidUUID(d.Session) || len(d.Tasks) == 0 || len(d.Tasks) > 64 {
		return d, errors.New("invalid task declaration version, session or task count")
	}
	seen := make(map[string]bool, len(d.Tasks))
	for _, task := range d.Tasks {
		entity, err := hex.DecodeString(task.Entity)
		if !events.ValidUUID(task.ID) || seen[task.ID] || task.PID == 0 || task.PID > 1<<31-1 ||
			err != nil || len(entity) != 32 || hex.EncodeToString(entity) != task.Entity ||
			task.Start == 0 || task.Start >= task.End ||
			len(task.Files) > 64 || len(task.Peers) > 64 {
			return d, errors.New("invalid task identity, window or policy size")
		}
		seen[task.ID] = true
		for _, f := range task.Files {
			inode, err := strconv.ParseUint(f.Inode, 10, 64)
			if err != nil || inode == 0 || strconv.FormatUint(inode, 10) != f.Inode ||
				f.Major > 4095 || f.Minor > 1048575 || access(f.Access) == 0 {
				return d, errors.New("invalid file policy")
			}
		}
		for _, p := range task.Peers {
			ip, err := netip.ParseAddr(p.Address)
			if err != nil || ip.Zone() != "" || ip.String() != p.Address ||
				p.Port == 0 || ip.Is4() && p.Scope != 0 {
				return d, errors.New("invalid network policy")
			}
		}
	}
	return d, nil
}

func access(mode string) uint8 {
	switch mode {
	case "read":
		return 1
	case "write":
		return 2
	case "read_write":
		return 3
	default:
		return 0
	}
}

func verdict(task Task, event events.Event) string {
	if file := event.File; file != nil {
		var granted uint8
		for _, f := range task.Files {
			if f.Major == *file.DeviceMajor && f.Minor == *file.DeviceMinor && f.Inode == file.Inode {
				granted |= access(f.Access)
			}
		}
		if requested := access(file.Access); granted&requested == requested {
			return "within_declared_scope"
		}
		return "outside_declared_scope"
	}
	if n := event.Network; n != nil {
		if slices.Contains(task.Peers, Peer{n.PeerAddress, n.PeerPort, n.PeerScopeID}) {
			return "within_declared_scope"
		}
		return "outside_declared_scope"
	}
	return "observed_only"
}

// Evaluate uses the exact snapshot digest and collector session signed by the
// runtime authority. A shared process window cannot supply task attribution.
func Evaluate(tenant, endpoint string, lines [][]byte, raw, key, signature []byte) (Report, error) {
	d, err := parse(raw, key, signature)
	if err != nil {
		return Report{}, err
	}
	if d.Tenant != tenant || d.Endpoint != endpoint {
		return Report{}, errors.New("task declaration scope differs from requested partition")
	}
	dataset, err := behavior.Parse(tenant, endpoint, lines)
	if err != nil {
		return Report{}, err
	}
	snap := dataset.Describe()
	if d.Snapshot != snap.Digest {
		return Report{}, errors.New("task declaration does not cover this exact snapshot")
	}
	r := Report{Version: Version, Snapshot: snap, Session: d.Session, Manifest: sha(raw), Signer: sha(key),
		Continuity: "unknown", Tasks: make([]Window, 0, len(d.Tasks)), Observations: []Observation{}}
	for _, task := range d.Tasks {
		r.Tasks = append(r.Tasks, Window{task.ID, task.PID, task.Entity, task.Start, task.End})
	}
	seen := make(map[string]bool)
	sessionPresent := false
	for _, line := range lines {
		e, err := events.ParseLine(line)
		if err != nil {
			return Report{}, err
		}
		if e.SessionID != d.Session || e.Host.OS != "linux" || seen[e.EventID] {
			continue
		}
		sessionPresent = true
		seen[e.EventID] = true
		if e.Category != "process" && e.File == nil && e.Network == nil {
			continue
		}
		ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
		if err != nil {
			return Report{}, err
		}
		o := Observation{Event: e.EventID, Digest: sha(line), Type: e.Type, Outcome: e.Outcome,
			PID: e.Process.PID, NS: ns, Attribution: "no_matching_task", Verdict: "unknown"}
		if e.Process.EntityID == "" {
			o.Attribution = "process_identity_unavailable"
		} else {
			var match *Task
			for i := range d.Tasks {
				t := &d.Tasks[i]
				if t.PID != e.Process.PID || t.Entity != e.Process.EntityID || ns < t.Start || ns >= t.End {
					continue
				}
				if match != nil {
					o.Attribution = "overlapping_task_windows"
					match = nil
					break
				}
				match = t
			}
			if match != nil {
				o.Task, o.Attribution, o.Verdict = match.ID, "signed_runtime_binding", verdict(*match, e)
			}
		}
		r.Observations = append(r.Observations, o)
	}
	if !sessionPresent {
		return Report{}, errors.New("declared Linux session absent from snapshot")
	}
	slices.SortFunc(r.Observations, func(a, b Observation) int {
		if order := cmp.Compare(a.NS, b.NS); order != 0 {
			return order
		}
		return cmp.Compare(a.Event, b.Event)
	})
	return r, nil
}
