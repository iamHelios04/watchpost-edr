package detection

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"helios.local/edr/schema/events"
)

const tenant = "11111111-1111-4111-8111-111111111111"
const endpoint = "22222222-2222-4222-8222-222222222222"

func sample(kind string, ordinal int, ns uint64) events.Event {
	e := events.Event{
		SchemaVersion: "0.8", EventID: fmt.Sprintf("00000000-0000-4000-8000-%012x", ordinal),
		SessionID: "33333333-3333-4333-8333-333333333333", SensorVersion: "fixture",
		ObservedAt: "2026-12-26T00:00:00Z", Type: kind, Outcome: "success",
		Host:        events.Host{EndpointID: endpoint, OS: "linux", Arch: "amd64"},
		Time:        events.CaptureTime{MonotonicNS: strconv.FormatUint(ns, 10), Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only"},
		Process:     events.Process{PID: 23, EntityID: strings.Repeat("a", 64)},
		Extensions:  events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace", CgroupID: "13"}},
		FieldStatus: map[string]string{"process.ppid": "unsupported", "process.name": "redacted", "process.exec_filename": "redacted", "user.uid": "redacted", "user.gid": "redacted"},
	}
	switch kind {
	case "process.exec":
		e.Category, e.Action, e.Source = "process", "exec", events.ExecSource
		e.Extensions.Linux.CgroupID = ""
		e.FieldStatus["process.parent_entity_id"] = "unsupported"
		e.Process.ExecFilename = "/tmp/lab-example"
		delete(e.FieldStatus, "process.exec_filename")
	case "network.connect":
		e.Category, e.Action, e.Source = "network", "connect", events.NetworkSource
		e.Network = &events.Network{Family: "ipv4", PeerAddress: "192.0.2.42", PeerPort: 443}
	case "memory.protect":
		e.Category, e.Action, e.Source = "memory", "protect", events.MemorySource
		mask := uint32(7)
		e.Memory = &events.Memory{Length: "4096", RequestedProtection: &mask}
	case "process.credential_commit":
		e.Category, e.Action, e.Source, e.Outcome = "process", "commit_credentials", events.CredentialSource, "observed"
		user, root := uint32(1000), uint32(0)
		v := events.CredentialValues{UID: &user, GID: &user, EffectiveUID: &user, EffectiveGID: &user, EffectiveCaps: "0", PermittedCaps: "0"}
		e.Credentials = &events.CredentialTransition{Before: v, Next: v}
		e.Credentials.Next.EffectiveUID = &root
	}
	return e
}
func wire(t *testing.T, e events.Event) []byte {
	t.Helper()
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return line
}
func run(t *testing.T, input ...events.Event) Report {
	t.Helper()
	var lines [][]byte
	for _, e := range input {
		lines = append(lines, wire(t, e))
	}
	r, err := Evaluate(tenant, endpoint, lines)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func TestRulesAndReplay(t *testing.T) {
	x := sample("process.exec", 1, 100)
	n := sample("network.connect", 2, 101)
	m := sample("memory.protect", 3, 102)
	c := sample("process.credential_commit", 4, 103)
	got := run(t, c, m, n, x, n)
	again := run(t, n, x, m, n, c)
	if !reflect.DeepEqual(got, again) || got.Events != 4 || got.Duplicates != 1 || len(got.Findings) != 4 {
		t.Fatalf("non-reproducible or incomplete report: %+v", got)
	}
	for i, rule := range []Rule{execRule, connectRule, memoryRule, credentialRule} {
		if got.Findings[i].Rule != rule {
			t.Fatalf("unexpected finding %d", i)
		}
	}
	f := got.Findings[1]
	if len(f.Evidence) != 2 || f.Evidence[0].EventID != x.EventID || f.Evidence[1].EventID != n.EventID {
		t.Fatal("incorrect provenance")
	}
	other, err := Evaluate(endpoint, endpoint, [][]byte{wire(t, x), wire(t, n)})
	if err != nil || other.Findings[1].ID == f.ID {
		t.Fatal("tenant namespace collision")
	}
}
func TestCorrelationBoundaries(t *testing.T) {
	for _, name := range []string{"inside", "deadline", "late", "backwards", "equal", "different_pid", "reused_pid", "other_session", "missing_identity", "redacted_exec", "missing_exec_identity", "loopback", "alias", "another_image", "ambiguous_images"} {
		t.Run(name, func(t *testing.T) {
			x := sample("process.exec", 1, 100)
			n := sample("network.connect", 2, 105)
			var extra []events.Event
			switch name {
			case "deadline":
				n.Time.MonotonicNS = strconv.FormatUint(100+window, 10)
			case "late":
				n.Time.MonotonicNS = strconv.FormatUint(101+window, 10)
			case "backwards":
				n.Time.MonotonicNS = "99"
			case "equal":
				n.Time.MonotonicNS = "100"
			case "different_pid":
				n.Process.PID++
			case "reused_pid":
				n.Process.EntityID = strings.Repeat("b", 64)
			case "other_session":
				n.SessionID = endpoint
			case "missing_identity":
				n.Process.EntityID = ""
				n.FieldStatus["process.entity_id"] = "redacted"
			case "missing_exec_identity":
				x.Process.EntityID = ""
				x.FieldStatus["process.entity_id"] = "redacted"
			case "redacted_exec":
				x.Process.ExecFilename = ""
				x.FieldStatus["process.exec_filename"] = "redacted"
			case "alias":
				x.Process.ExecFilename = "/tmp/../usr/bin/app"
			case "loopback":
				n.Network.PeerAddress = "127.0.0.1"
			case "another_image", "ambiguous_images":
				replacement := sample("process.exec", 3, 102)
				if name == "ambiguous_images" {
					replacement.Time.MonotonicNS = x.Time.MonotonicNS
				}
				replacement.Process.ExecFilename = "/usr/bin/other"
				extra = append(extra, replacement)
			}
			r := run(t, append(extra, n, x)...)
			match := false
			for _, f := range r.Findings {
				if f.Rule.ID == connectRule.ID {
					match = true
				}
			}
			if match != (name == "inside" || name == "deadline") {
				t.Fatalf("unexpected correlation %v", match)
			}
			if name == "redacted_exec" && r.MissingFilename != 1 {
				t.Fatal("did not report redaction")
			}
		})
	}
}
func TestBenignAndInvalidInputs(t *testing.T) {
	x := sample("process.exec", 1, 100)
	x.Process.ExecFilename = "/usr/bin/app"
	m := sample("memory.protect", 2, 101)
	*m.Memory.RequestedProtection = 5
	c := sample("process.credential_commit", 3, 102)
	c.Credentials.Before, c.Credentials.Next = c.Credentials.Next, c.Credentials.Before
	if len(run(t, x, m, c).Findings) != 0 {
		t.Fatal("unexpected benign finding")
	}
	first := wire(t, x)
	x.Process.PID++
	for _, lines := range [][][]byte{{first, wire(t, x)}, {first, []byte("bad\n")}, make([][]byte, MaxRecords+1)} {
		if _, err := Evaluate(tenant, endpoint, lines); err == nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
	if _, err := Evaluate(tenant, tenant, [][]byte{first}); err == nil {
		t.Fatal("wrong endpoint accepted")
	}
	if r := run(t); r.Findings == nil || r.Events != 0 || r.Continuity != "unknown" {
		t.Fatal("incorrect empty report")
	}
}

func TestServiceShell(t *testing.T) {
	for _, name := range []string{"matched", "unverified_parent", "wrong_ppid", "different_session", "ordinary_child", "same_time", "prior_reexec", "pid_only", "server_network"} {
		t.Run(name, func(t *testing.T) {
			parent := sample("process.exec", 1, 100)
			parent.Process.ExecFilename = "/usr/sbin/nginx"
			child := sample("process.exec", 2, 105)
			child.Process.PID++
			child.Process.EntityID = strings.Repeat("b", 64)
			child.Process.ExecFilename = "/bin/sh"
			ppid := parent.Process.PID
			child.Process.PPID = &ppid
			child.Process.ParentEntityID = parent.Process.EntityID
			delete(child.FieldStatus, "process.ppid")
			delete(child.FieldStatus, "process.parent_entity_id")
			input := []events.Event{parent}
			switch name {
			case "unverified_parent":
				child.Process.ParentEntityID = strings.Repeat("c", 64)
			case "wrong_ppid":
				ppid += 5
			case "different_session":
				child.SessionID = tenant
			case "ordinary_child":
				child.Process.ExecFilename = "/usr/bin/helper"
			case "same_time":
				child.Time = parent.Time
			case "prior_reexec":
				other := sample("process.exec", 3, 103)
				other.Process.ExecFilename = "/usr/bin/helper"
				input = append(input, other)
			case "pid_only":
				child.Process.ParentEntityID = ""
				child.FieldStatus["process.parent_entity_id"] = "redacted"
			case "server_network":
				child = sample("network.connect", 2, 105)
			}
			r := run(t, append(input, child)...)
			if name == "matched" {
				if len(r.Findings) != 1 || r.Findings[0].Rule.ID != serviceShellRule.ID || r.Findings[0].Evidence[0].EventID != parent.EventID {
					t.Fatal("missing parent evidence")
				}
			} else if len(r.Findings) != 0 {
				t.Fatal("unsupported parent correlation")
			}
		})
	}
}

func TestFullSnapshot(t *testing.T) {
	lines := make([][]byte, MaxRecords)
	for i := range lines {
		e := sample("process.exec", i+1, uint64(i))
		e.Process.ExecFilename = "/usr/bin/worker"
		lines[i] = wire(t, e)
	}
	r, err := Evaluate(tenant, endpoint, lines)
	if err != nil || r.Events != MaxRecords || len(r.Findings) != 0 {
		t.Fatal("full benign snapshot failed", err)
	}
}
