package behavior

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"testing"
	"time"

	"helios.local/edr/internal/detection"
	"helios.local/edr/schema/events"
)

const tenant = "11111111-1111-4111-8111-111111111111"
const endpoint = "22222222-2222-4222-8222-222222222222"

func fixture(t testing.TB, id, day, minute int, feature string, network bool) []byte {
	t.Helper()
	e := events.Event{SchemaVersion: "0.8", EventID: fmt.Sprintf("00000000-0000-4000-8000-%012x", id),
		SessionID: fmt.Sprintf("33333333-3333-4333-8333-%012x", day), SensorVersion: "fixture", Category: "process", Action: "exec", Outcome: "success", Type: "process.exec", Source: events.ExecSource,
		ObservedAt: time.Date(2026, 1, day, 0, minute, 0, 0, time.UTC).Format(time.RFC3339Nano),
		Host:       events.Host{OS: "linux", Arch: "amd64", EndpointID: endpoint}, Time: events.CaptureTime{Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only", MonotonicNS: strconv.FormatUint(uint64(time.Minute)*uint64(minute)+uint64(id), 10)},
		Process: events.Process{PID: 3, ExecFilename: feature}, Extensions: events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
		FieldStatus: map[string]string{"process.entity_id": "redacted", "process.parent_entity_id": "unsupported", "process.name": "redacted", "process.ppid": "unsupported", "user.uid": "redacted", "user.gid": "redacted"}}
	if network {
		e.Type, e.Action, e.Category, e.Source = "network.connect", "connect", "network", events.NetworkSource
		e.Process.ExecFilename = ""
		e.FieldStatus["process.exec_filename"] = "redacted"
		delete(e.FieldStatus, "process.parent_entity_id")
		e.Extensions.Linux.CgroupID = "10"
		e.Network = &events.Network{Family: "ipv4", PeerAddress: feature, PeerPort: 443}
	}
	if !network && feature == "" {
		e.FieldStatus["process.exec_filename"] = "redacted"
	}
	b, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func dataset(t testing.TB, lines [][]byte) Dataset {
	t.Helper()
	d, err := Parse(tenant, endpoint, lines)
	if err != nil {
		t.Fatal(err)
	}
	return d
}
func history(t testing.TB) [][]byte {
	var data [][]byte
	for day := 1; day <= 3; day++ {
		for i := 0; i < 8; i++ {
			data = append(data, fixture(t, day*100+i, day, i, "/usr/bin/usual", false), fixture(t, day*100+i+10, day, i, "192.0.2.1", true))
		}
	}
	return data
}
func TestCompare(t *testing.T) {
	lines := history(t)
	base := dataset(t, lines)
	batch := [][]byte{lines[0], fixture(t, 900, 4, 1, "/usr/bin/usual", false), fixture(t, 901, 4, 1, "/usr/bin/new", false), fixture(t, 902, 4, 1, "", false)}
	for i := 1; i <= 6; i++ {
		batch = append(batch, fixture(t, 910+i, 4, 1, fmt.Sprintf("192.0.2.%d", i), true))
	}
	current := dataset(t, batch)
	r, err := Compare(base, current, base.digest)
	if err != nil || r.Overlap != 1 || r.MissingPath != 1 || len(r.Evaluated) != 9 || len(r.Findings) != 7 || r.Profiles[fanout].Unusual != 1 || r.Rules.Events != 9 {
		t.Fatal("incorrect comparison", err, r)
	}
	for _, f := range r.Findings {
		if f.Model == fanout && (f.Threshold != 4 || len(f.Evidence) != 6 || f.Trigger != f.Evidence[4]) {
			t.Fatal("incorrect fanout evidence")
		}
	}
	for i, j := 0, len(batch)-1; i < j; i, j = i+1, j-1 {
		batch[i], batch[j] = batch[j], batch[i]
	}
	r2, err := Compare(base, dataset(t, append(batch, batch[0])), base.digest)
	if err != nil || !reflect.DeepEqual(r, r2) {
		t.Fatal("unstable replay report", err)
	}
}
func TestTrustAndAbstention(t *testing.T) {
	lines := history(t)
	base := dataset(t, lines)
	cases := [][][]byte{{fixture(t, 101, 4, 1, "/usr/bin/changed", false)}, {fixture(t, 999, 2, 4, "/usr/bin/too-early", false)}}
	for _, v := range cases {
		if _, err := Compare(base, dataset(t, v), base.digest); err == nil {
			t.Fatal("bad holdout accepted")
		}
	}
	current := dataset(t, [][]byte{fixture(t, 901, 40, 0, "/tmp/new", false)})
	r, err := Compare(base, current, base.digest)
	if err != nil || r.Profiles[execPath].Abstained != 1 || len(r.Findings) != 0 || len(r.Rules.Findings) != 1 {
		t.Fatal("staleness must preserve deterministic alerts", err)
	}
	if _, err = Compare(base, current, "unapproved"); err == nil {
		t.Fatal("unapproved baseline")
	}
	if _, err = Parse(tenant, tenant, lines); err == nil {
		t.Fatal("cross-endpoint input")
	}
	foreign, err := Parse(endpoint, endpoint, lines)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Compare(base, foreign, base.digest); err == nil {
		t.Fatal("cross-tenant comparison")
	}
	if _, err = Parse(tenant, endpoint, [][]byte{lines[0], []byte("{}\n")}); err == nil {
		t.Fatal("malformed evidence")
	}
	if _, err = Parse(tenant, endpoint, make([][]byte, 4097)); err == nil {
		t.Fatal("unbounded input")
	}
	thin := dataset(t, lines[:4])
	r, err = Compare(thin, current, thin.digest)
	if err != nil || r.Profiles[execPath].Abstained != 1 {
		t.Fatal("sparse baseline scored")
	}
}
func TestPoisoningAndDrift(t *testing.T) {
	lines := history(t)
	for i := 0; i < 25; i++ {
		lines = append(lines, fixture(t, 500+i, 2, 1, "/usr/bin/once", false))
	}
	base := dataset(t, lines)
	var now [][]byte
	for i := 0; i < 20; i++ {
		now = append(now, fixture(t, 800+i, 4, i, "/usr/bin/once", false))
	}
	r, err := Compare(base, dataset(t, now), base.digest)
	if err != nil || !r.Profiles[execPath].ReviewDrift || r.Profiles[execPath].Unusual != 20 || r.Findings[0].Observed != 1 {
		t.Fatal("repeated history on one day must not establish familiarity", err)
	}
}
func BenchmarkCompare(b *testing.B) {
	base := dataset(b, history(b))
	var lines [][]byte
	for i := 0; i < 256; i++ {
		lines = append(lines, fixture(b, 1000+i, 4, i%60, "/usr/bin/usual", false))
	}
	current := dataset(b, lines)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := Compare(base, current, base.digest)
		if err != nil || len(r.Evaluated) != 256 {
			b.Fatal(err)
		}
		if _, err = json.Marshal(r); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRulesOnly(b *testing.B) {
	var lines [][]byte
	for i := 0; i < 256; i++ {
		lines = append(lines, fixture(b, 1000+i, 4, i%60, "/usr/bin/usual", false))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := detection.Evaluate(tenant, endpoint, lines)
		if err != nil || r.Events != 256 {
			b.Fatal(err)
		}
		if _, err = json.Marshal(r); err != nil {
			b.Fatal(err)
		}
	}
}

func TestChronologyAndReferenceImmutability(t *testing.T) {
	lines := history(t)
	base := dataset(t, lines)
	row := fixture(t, 811, 4, 0, "/opt/new", false)
	var event events.Event
	if err := json.Unmarshal(row, &event); err != nil {
		t.Fatal(err)
	}
	event.SessionID = base.rows[0].e.SessionID
	event.Time.MonotonicNS = "1"
	late, err := event.Line()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Compare(base, dataset(t, [][]byte{late}), base.digest); err == nil {
		t.Fatal("later receipt concealed earlier capture")
	}
	batch := dataset(t, [][]byte{row})
	row[0] = '!'
	r, err := Compare(base, batch, base.digest)
	if err != nil || len(r.Findings) != 1 {
		t.Fatal("caller mutated approved bytes", err)
	}
	r, err = Compare(base, base, base.digest)
	if err != nil || r.Overlap != len(base.rows) || r.Rules.Events != 0 || len(r.Findings) != 0 {
		t.Fatal("history leaked into holdout", err)
	}
}

func TestExpiredTrainingDays(t *testing.T) {
	lines := history(t)
	lines = append(lines, fixture(t, 400, 50, 0, "/usr/bin/current", false))
	base := dataset(t, lines)
	current := dataset(t, [][]byte{fixture(t, 401, 51, 0, "/opt/new", false)})
	r, err := Compare(base, current, base.digest)
	if err != nil || r.Profiles[execPath].BaselineDays != 1 || r.Profiles[execPath].Abstained != 1 {
		t.Fatal("expired days counted toward readiness", err)
	}
}

func TestWindowSeparationAndRobustThreshold(t *testing.T) {
	lines := history(t)
	// One high-fanout training day must not erase a departure from two ordinary days.
	for i := 0; i < 12; i++ {
		lines = append(lines, fixture(t, 500+i, 2, 0, fmt.Sprintf("198.51.100.%d", i+1), true))
	}
	base := dataset(t, lines)
	var now [][]byte
	for i := 0; i < 8; i++ {
		now = append(now, fixture(t, 600+i, 4, i/4, fmt.Sprintf("203.0.113.%d", i+1), true))
	}
	r, err := Compare(base, dataset(t, now), base.digest)
	if err != nil || r.Profiles[fanout].Scored != 2 || r.Profiles[fanout].Unusual != 0 {
		t.Fatal("unrelated minutes merged", err)
	}
	now = append(now, fixture(t, 610, 4, 1, "203.0.113.12", true))
	r, err = Compare(base, dataset(t, now), base.digest)
	if err != nil || r.Profiles[fanout].Unusual != 1 {
		t.Fatal("daily peak threshold shifted", err)
	}
}

func TestSplitCaptureMinute(t *testing.T) {
	lines := history(t)
	base := dataset(t, lines)
	// The last reference connect is in minute seven of day three's session.
	var next events.Event
	if err := json.Unmarshal(fixture(t, 980, 3, 7, "203.0.113.90", true), &next); err != nil {
		t.Fatal(err)
	}
	next.ObservedAt = "2026-01-03T00:07:01Z"
	wire, err := next.Line()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Compare(base, dataset(t, [][]byte{wire}), base.digest)
	if err != nil || r.Profiles[fanout].AbstentionReasons["split_window"] != 1 || r.Profiles[service].Scored != 1 {
		t.Fatal("split-minute policy", err)
	}
}
