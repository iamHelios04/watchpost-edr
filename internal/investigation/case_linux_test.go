package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"helios.local/edr/internal/behavior"
	"helios.local/edr/schema/events"
)

const tenant = "11111111-1111-4111-8111-111111111111"

func record(t *testing.T, n int, ns uint64, pid uint32, entity string) events.Event {
	t.Helper()
	raw, err := os.ReadFile("../../schema/events/testdata/compat/additive-exec.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	e, err := events.ParseLine(raw)
	if err != nil {
		t.Fatal(err)
	}
	e.SchemaVersion = "0.8"
	e.EventID = fmt.Sprintf("00000000-0000-4000-8000-%012x", n)
	e.Time.MonotonicNS = strconv.FormatUint(ns, 10)
	e.Process.PID = pid
	e.Process.EntityID = entity
	if entity != "" {
		delete(e.FieldStatus, "process.entity_id")
	}
	return e
}
func parent(e *events.Event, p events.Event) {
	pid := p.Process.PID
	e.Process.PPID = &pid
	e.Process.ParentEntityID = p.Process.EntityID
	delete(e.FieldStatus, "process.ppid")
	delete(e.FieldStatus, "process.parent_entity_id")
}
func build(t *testing.T, origin events.Event, rows ...events.Event) Case {
	t.Helper()
	rows = append(rows, origin)
	var lines [][]byte
	for _, e := range rows {
		line, err := e.Line()
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	data, err := behavior.Parse(tenant, origin.Host.EndpointID, lines)
	if err != nil {
		t.Fatal(err)
	}
	f := Selection{ID: strings.Repeat("e", 64), Layer: 3, Session: origin.SessionID, Trigger: origin.EventID, Evidence: []string{origin.EventID}}
	c, err := Build(data.Describe(), nil, f, lines)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestTimeline(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	p := record(t, 1, 1, 22, b)
	trigger := record(t, 4, 61_000_000_010, 42, a)
	parent(&trigger, p)
	trigger.Process.ExecFilename = "/tmp/<evidence>"
	delete(trigger.FieldStatus, "process.exec_filename")
	inside := record(t, 2, 1_000_000_010, 42, a)
	outside := record(t, 3, 1_000_000_009, 42, a)
	reused := record(t, 5, triggerTime(t, trigger)+1, 42, b)
	other := record(t, 6, triggerTime(t, trigger)+2, 42, a)
	other.SessionID = tenant
	c := build(t, trigger, reused, other, p, inside, outside)
	if len(c.Timeline) != 3 || c.Timeline[0].ID != p.EventID || c.Timeline[1].ID != inside.EventID || c.Timeline[2].Reason != "trigger" {
		t.Fatalf("wrong timeline: %v", len(c.Timeline))
	}
	if len(c.Ancestry.Observations) != 2 || c.Ancestry.Stop != "parent_unavailable" {
		t.Fatal(c.Ancestry)
	}
	for _, r := range c.Timeline {
		h := sha256.Sum256([]byte(r.Original))
		if r.Digest != hex.EncodeToString(h[:]) {
			t.Fatal("original bytes changed")
		}
	}
	var html bytes.Buffer
	if err := WriteHTML(&html, c); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html.String(), "<evidence>") || !strings.Contains(html.String(), "&lt;evidence&gt;") {
		t.Fatal("unsafe HTML")
	}
}
func triggerTime(t *testing.T, e events.Event) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
func TestMissingAndAmbiguous(t *testing.T) {
	a := strings.Repeat("a", 64)
	trigger := record(t, 1, 500, 2, "")
	c := build(t, trigger, record(t, 2, 490, 2, a))
	if c.MissingIdentity != 1 || len(c.Timeline) != 1 || c.Ancestry.Stop != "process_identity_unavailable" {
		t.Fatal("PID-only context")
	}
	trigger = record(t, 1, 500, 2, a)
	p := record(t, 2, 400, 3, strings.Repeat("b", 64))
	parent(&trigger, p)
	dup := p
	dup.EventID = "11111111-1111-4111-8111-111111111114"
	c = build(t, trigger, p, dup)
	if c.Ancestry.Stop != "ambiguous_time" || len(c.Ancestry.Observations) != 1 {
		t.Fatal(c.Ancestry)
	}
	c = build(t, trigger)
	if c.Ancestry.Stop != "no_prior_observation" {
		t.Fatal(c.Ancestry)
	}
}
func TestContextBound(t *testing.T) {
	a := strings.Repeat("a", 64)
	trigger := record(t, 1, 500, 2, a)
	var rows []events.Event
	for i := 0; i < contextLimit+5; i++ {
		rows = append(rows, record(t, 10+i, uint64(i+1), 2, a))
	}
	c := build(t, trigger, rows...)
	if c.Omitted != 5 || len(c.Timeline) != contextLimit+1 || c.Timeline[contextLimit].ID != trigger.EventID {
		t.Fatal("context displaced evidence")
	}
}
