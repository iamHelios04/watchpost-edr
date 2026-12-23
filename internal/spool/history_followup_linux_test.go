package spool

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"helios.local/edr/schema/events"
)

func TestRetainedHistoryTimelineRotationAndExpiry(t *testing.T) {
	const endpoint = "1f7d4b67-091d-4026-a4fc-d481230b45ad"
	const otherSession = "1f7d4b67-091d-4026-a4fc-d481230b402f"
	dir, archive := t.TempDir(), t.TempDir()
	for _, name := range []string{dir, archive} {
		if err := os.Chmod(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var sourceKey, old, next [32]byte
	sourceKey[0], old[0], next[0] = 1, 2, 3
	s, err := Open(dir, sourceKey[:], Limits{Records: 16, Bytes: 65536, Age: 7 * 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	h, err := OpenHistory(archive, old[:], endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = h.Close() }()
	now := time.Now().Add(-time.Minute)
	save := func(seq int, at, parent string, session string) string {
		t.Helper()
		id := fmt.Sprintf("1f7d4b67-091d-4026-a4fc-%012x", seq)
		e, err := events.ParseLine(fixture(t, id))
		if err != nil {
			t.Fatal(err)
		}
		ppid := uint32(5)
		if parent == "f" {
			ppid = 6
		}
		e.SchemaVersion, e.Process.PID, e.Process.PPID = events.AncestryVersion, 2, &ppid
		e.Process.EntityID, e.Process.ParentEntityID = strings.Repeat("d", 64), strings.Repeat(parent, 64)
		e.Time.MonotonicNS = at
		delete(e.FieldStatus, "process.entity_id")
		delete(e.FieldStatus, "process.ppid")
		if session != "" {
			e.SessionID = session
		}
		line, err := e.Line()
		if err != nil {
			t.Fatal(err)
		}
		atNS, err := strconv.Atoi(at)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Append(line, now.Add(time.Duration(atNS)*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if err := h.Retain(s, e, now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := h.Retain(s, e, now.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := save(1, "10", "e", "")
	save(2, "20", "f", "")
	save(3, "30", "f", otherSession)
	if got := h.Stats(); got.Retained != 3 || got.Pending.Records != 3 {
		t.Fatalf("duplicate insertion changed retained totals: %+v", got)
	}
	parents, err := h.Parents(context.Background(), first)
	if err != nil || len(parents.Samples) != 2 || parents.Samples[1].Relation != "different_parent_observed" {
		t.Fatalf("unexpected parent samples: %+v %v", parents, err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if count, err := RotateEndpoint(context.Background(), archive, old[:], next[:], endpoint, true); err != nil || count != 3 {
		t.Fatalf("history rotation returned %d, %v", count, err)
	}
	if wrong, err := OpenHistory(archive, old[:], endpoint, 0); err == nil {
		wrong.Close()
		t.Fatal("retired history key accepted")
	}
	h, err = OpenHistory(archive, next[:], endpoint, 0)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := h.Timeline(context.Background(), first)
	if err != nil || len(rows) != 3 || rows[1].Boundary || !rows[2].Boundary || rows[2].Session != otherSession {
		t.Fatalf("session gap was not explicit: %+v %v", rows, err)
	}
	if err := h.Prune(now.Add(25 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := h.Stats(); got.Expired != 3 || got.Pending.Records != 0 || s.Usage().Records != 3 {
		t.Fatalf("history expiry changed the delivery queue: %+v", got)
	}
}
