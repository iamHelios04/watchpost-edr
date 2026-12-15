//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"fmt"
	"io"
	"strconv"
	"time"

	"helios.local/edr/schema/events"
)

type profile struct {
	details                         bool
	endpoint, session, boot, sensor string
}

func (p profile) normalize(o observation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	eventID, err := events.NewUUID(random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e := events.Event{
		SchemaVersion: events.Version, EventID: eventID, SessionID: p.session,
		Category: "process", Type: "process.exec", Action: "exec", Outcome: "success",
		Source: events.ExecSource, SensorVersion: p.sensor,
		ObservedAt:  received.UTC().Format(time.RFC3339Nano),
		Time:        events.CaptureTime{MonotonicNS: strconv.FormatUint(o.monotonic, 10), Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only"},
		Host:        events.Host{OS: "linux", Arch: "amd64", EndpointID: p.endpoint},
		Process:     events.Process{PID: o.pid},
		Extensions:  events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
		FieldStatus: make(map[string]string, 6),
	}
	if !p.details {
		e.FieldStatus["process.ppid"] = "unsupported"
		for _, path := range []string{"process.entity_id", "process.name", "process.exec_filename", "user.uid", "user.gid"} {
			e.FieldStatus[path] = "redacted"
		}
		return e, 0, nil
	}
	if o.flags&hasParent != 0 {
		e.Process.PPID = &o.ppid
	} else {
		e.FieldStatus["process.ppid"] = "unavailable"
	}
	if o.flags&hasCreds != 0 {
		e.User = &events.User{UID: &o.uid, GID: &o.gid}
		e.Extensions.Linux.UserScope = "initial_user_namespace_real"
	} else {
		e.FieldStatus["user.uid"] = "unavailable"
		e.FieldStatus["user.gid"] = "unavailable"
	}
	if o.flags&hasStart != 0 {
		key := fmt.Sprintf("%s/%s/%d/%d", p.endpoint, p.boot, o.pid, o.start)
		e.Process.EntityID = fmt.Sprintf("%x", sha256.Sum256([]byte(key)))
	} else {
		e.FieldStatus["process.entity_id"] = "unavailable"
	}
	if o.comm != "" {
		e.Process.Name = o.comm
	} else {
		e.FieldStatus["process.name"] = "unavailable"
	}
	if o.filename != "" {
		e.Process.ExecFilename = o.filename
	} else {
		e.FieldStatus["process.exec_filename"] = "unavailable"
	}
	return e, uint64(len(e.FieldStatus)), nil
}
