package governance

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"helios.local/edr/schema/events"
)

type Authority struct {
	Key     string `json:"public_key_hex"`
	Role    string `json:"role"`
	From    int64  `json:"valid_from"`
	Until   int64  `json:"valid_until"`
	Revoked bool   `json:"revoked"`
}

type Registry struct {
	Version     string      `json:"version"`
	Tenant      string      `json:"tenant_id"`
	Endpoint    string      `json:"endpoint_id"`
	Authorities []Authority `json:"authorities"`
}

type Approval struct {
	Version  string `json:"version"`
	Tenant   string `json:"tenant_id"`
	Endpoint string `json:"endpoint_id"`
	Session  string `json:"session_id"`
	ID       string `json:"task_id"`
	From     int64  `json:"valid_from"`
	Until    int64  `json:"valid_until"`
	Files    []File `json:"allowed_file_access"`
	Peers    []Peer `json:"allowed_connect_peers"`
}

type Receipt struct {
	Version  string `json:"version"`
	Approval string `json:"approval_sha256"`
	PID      uint32 `json:"pid"`
	Start    uint64 `json:"start_ns,string"`
	End      uint64 `json:"end_ns,string"`
	Started  int64  `json:"started_unix"`
	Finished int64  `json:"finished_unix"`
}

type ReviewCounts struct {
	Within   int `json:"within_scope"`
	Outside  int `json:"outside_scope"`
	Unknown  int `json:"unknown"`
	Observed int `json:"observed_only"`
}

type Proof struct {
	Counts   ReviewCounts `json:"counts"`
	Registry string       `json:"registry_sha256"`
	Approver string       `json:"approver_sha256"`
	Approval string       `json:"approval_sha256"`
	Create   string       `json:"create_event_id"`
	Exec     string       `json:"exec_event_id"`
	Exit     string       `json:"exit_event_id"`
}

type Inputs struct {
	Registry, Approval, ApprovalSignature, Receipt, ReceiptSignature []byte
}

func canonicalJSON(raw []byte, target any) error {
	if len(raw) > MaxManifest || json.Unmarshal(raw, target) != nil {
		return errors.New("invalid task document")
	}
	canonical, err := json.Marshal(target)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return errors.New("task document requires canonical encoding and field order")
	}
	return nil
}

func (in Inputs) verify(tenant, endpoint string, now int64) (Approval, Receipt, Proof, string, error) {
	return in.verifyMode(tenant, endpoint, now, false)
}

func (in Inputs) verifyMode(tenant, endpoint string, now int64, live bool) (Approval, Receipt, Proof, string, error) {
	var reg Registry
	var a Approval
	var r Receipt
	var proof Proof
	fail := func(reason string) (Approval, Receipt, Proof, string, error) {
		return Approval{}, Receipt{}, Proof{}, "", errors.New(reason)
	}
	if canonicalJSON(in.Registry, &reg) != nil || reg.Version != "WP-TRUST-1" || reg.Tenant != tenant || reg.Endpoint != endpoint || len(reg.Authorities) > 32 {
		return fail("invalid task trust scope")
	}
	if canonicalJSON(in.Approval, &a) != nil || a.Version != "WP-APPROVAL-1" || a.Tenant != tenant || a.Endpoint != endpoint ||
		!events.ValidUUID(a.ID) || !events.ValidUUID(a.Session) || a.From <= 0 || a.Until <= a.From || a.Until-a.From > 86400 || a.Files == nil || a.Peers == nil {
		return fail("invalid task approval")
	}
	if canonicalJSON(in.Receipt, &r) != nil || r.Approval != sha(in.Approval) || r.Started < a.From || r.Started > now || r.PID == 0 || r.PID > 1<<31-1 || r.Start == 0 {
		return fail("invalid task launch")
	}
	if live {
		if r.Version != "WP-START-1" || r.Finished != 0 || r.End != 0 || now >= a.Until {
			return fail("invalid active task window")
		}
	} else if r.Version != "WP-LAUNCH-1" || r.Finished >= a.Until || r.Finished < r.Started || r.Finished > now || r.Start >= r.End ||
		r.End-r.Start > uint64(r.Finished-r.Started+1)*uint64(time.Second) {
		return fail("invalid completed task window")
	}
	seen := map[string]bool{}
	var signer string
	for _, entry := range reg.Authorities {
		key, err := hex.DecodeString(entry.Key)
		if err != nil || len(key) != ed25519.PublicKeySize || entry.Key != hex.EncodeToString(key) || seen[entry.Key] ||
			entry.From <= 0 || entry.Until <= entry.From || (entry.Role != "approval" && entry.Role != "runtime") {
			return fail("invalid or duplicate task authority")
		}
		seen[entry.Key] = true
		if entry.Revoked || entry.From > r.Started || entry.Until <= now {
			continue
		}
		if entry.Role == "approval" && ed25519.Verify(key, in.Approval, in.ApprovalSignature) {
			proof.Approver = sha(key)
		}
		if entry.Role == "runtime" && ed25519.Verify(key, in.Receipt, in.ReceiptSignature) {
			signer = sha(key)
		}
	}
	if signer == "" || proof.Approver == "" {
		return fail("missing current independent signatures")
	}
	proof.Registry = sha(in.Registry)
	proof.Approval = r.Approval
	return a, r, proof, signer, nil
}

// Managed requires an observed lifetime for a dedicated, single-exec worker.
// Process ancestry alone cannot establish delegation to another worker.
func Managed(tenant, endpoint string, lines [][]byte, in Inputs, now time.Time) (Report, error) {
	a, r, proof, signer, err := in.verify(tenant, endpoint, now.Unix())
	if err != nil {
		return Report{}, err
	}
	snap, err := snapshot(tenant, endpoint, lines)
	if err != nil {
		return Report{}, err
	}
	task := Task{ID: a.ID, PID: r.PID, Files: a.Files, Peers: a.Peers}
	var execNS uint64
	seen := map[string]bool{}
	for _, line := range lines {
		e, err := events.ParseLine(line)
		if err != nil {
			return Report{}, err
		}
		if e.SessionID != a.Session || e.Process.PID != r.PID || seen[e.EventID] {
			continue
		}
		seen[e.EventID] = true
		ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
		if err != nil {
			return Report{}, err
		}
		if ns < r.Start || ns >= r.End {
			continue
		}
		var ref *string
		switch e.Type {
		case "process.create":
			ref = &proof.Create
			task.Start = ns
		case "process.exec":
			ref = &proof.Exec
			execNS = ns
		case "process.exit":
			ref = &proof.Exit
			task.End = ns + 1
		default:
			continue
		}
		if *ref != "" || e.Process.EntityID == "" || task.Entity != "" && task.Entity != e.Process.EntityID {
			return Report{}, errors.New("ambiguous worker lifetime")
		}
		task.Entity = e.Process.EntityID
		*ref = e.EventID
	}
	if proof.Create == "" || proof.Exec == "" || proof.Exit == "" || task.Start >= execNS || execNS >= task.End-1 {
		return Report{}, errors.New("missing or unordered worker lifecycle evidence")
	}
	d := Declaration{Version: Version, Tenant: tenant, Endpoint: endpoint, Session: a.Session, Snapshot: snap.Digest, Tasks: []Task{task}}
	if err := validate(d); err != nil {
		return Report{}, err
	}
	report, err := evaluate(d, snap, lines, sha(in.Receipt), signer)
	if err != nil {
		return Report{}, err
	}
	report.Proof = &proof
	report.Version = "WP-MANAGED-1"
	// Only release evidence for the signed worker window. Pre-exec setup
	// belongs to the launcher and cannot establish task file permissions.
	selected := report.Observations[:0]
	for _, o := range report.Observations {
		if o.PID != task.PID || o.NS < task.Start || o.NS >= task.End {
			continue
		}
		if o.Task != "" {
			o.Attribution = "approved_worker_lifetime"
		}
		if o.NS <= execNS && o.Event != proof.Create && o.Event != proof.Exec {
			o.Task, o.Attribution, o.Verdict = "", "launch_boundary", "unknown"
		}
		switch o.Verdict {
		case "outside_declared_scope":
			proof.Counts.Outside++
		case "within_declared_scope":
			proof.Counts.Within++
		case "observed_only":
			proof.Counts.Observed++
		default:
			proof.Counts.Unknown++
		}
		selected = append(selected, o)
	}
	report.Observations = selected
	return report, nil
}
