package spool

import (
	"context"
	"fmt"
	"helios.local/edr/schema/events"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRetainedLineage(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	limits := Limits{Records: 10, Bytes: 32768, Age: time.Hour}
	open := func() *Spool {
		s, err := Open(dir, make([]byte, 32), limits)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	insert := func(seq int, at string, pid, ppid uint32, entity, parent string) string {
		t.Helper()
		id := fmt.Sprintf("1f7d4b67-091d-4026-a4fc-%012x", seq)
		e, err := events.ParseLine(fixture(t, id))
		if err != nil {
			t.Fatal(err)
		}
		e.SchemaVersion = events.AncestryVersion
		e.Process.PID = pid
		e.Process.EntityID = strings.Repeat(entity, 64)
		e.Time.MonotonicNS = at
		delete(e.FieldStatus, "process.entity_id")
		if parent != "" {
			e.Process.ParentEntityID = strings.Repeat(parent, 64)
			e.Process.PPID = &ppid
			delete(e.FieldStatus, "process.ppid")
		} else {
			e.FieldStatus["process.parent_entity_id"] = "unavailable"
		}
		line, err := e.Line()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Append(line, time.Now()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	child := insert(1, "50", 12, 11, "c", "b")
	insert(2, "49", 11, 0, "d", "") // same PID, different entity
	insert(3, "60", 11, 0, "b", "") // later observation
	parent := insert(4, "30", 11, 10, "b", "a")
	insert(5, "10", 10, 0, "a", "")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	defer s.Close()
	chain, err := s.Lineage(context.Background(), child)
	if err != nil || chain.Stop != "parent_unavailable" || len(chain.Observations) != 3 || chain.Observations[1].EventID != parent {
		t.Fatalf("%+v %v", chain, err)
	}
	if err := s.Ack(parent); err != nil {
		t.Fatal(err)
	}
	chain, err = s.Lineage(context.Background(), child)
	if err != nil || chain.Stop != "no_prior_observation" || len(chain.Observations) != 1 {
		t.Fatalf("%+v %v", chain, err)
	}
}
