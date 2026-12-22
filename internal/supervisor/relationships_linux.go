package supervisor

import (
	"strconv"

	"helios.local/edr/schema/events"
)

// Compare only ordered samples of the same boot-scoped entity. Drop
// ambiguous chains instead of inventing a reparent time or cause.
type parentMark struct {
	parent string
	stamp  uint64
	pid    uint32
}
type parentWindow map[string]parentMark

func (w parentWindow) observe(e events.Event, d *Durability) {
	id := e.Process.EntityID
	if id == "" {
		return
	}
	if e.Type == "process.exit" {
		delete(w, id)
		return
	}
	if e.Type != "process.create" && e.Type != "process.exec" && e.Type != "process.parent_snapshot" {
		return
	}
	old, seen := w[id]
	stamp, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
	if err != nil || e.Process.ParentEntityID == "" || e.Process.PPID == nil || seen && (stamp <= old.stamp || old.pid != e.Process.PID) {
		delete(w, id)
		d.ParentGaps++
		return
	}
	if !seen && len(w) >= 4096 {
		d.ParentGaps++
		return
	}
	if seen && old.parent != e.Process.ParentEntityID {
		d.ParentChanges++
	}
	w[id] = parentMark{e.Process.ParentEntityID, stamp, e.Process.PID}
}
