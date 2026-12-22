//go:build linux && amd64

package loader

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"helios.local/edr/schema/events"
)

type profile struct {
	objects                                                   objectScopes
	ancestry                                                  bool
	syscallCgroup                                             uint64
	activityScopes                                            activityScopes
	details, lifecycle                                        bool
	fileIO                                                    bool
	networkResults                                            bool
	fileCgroup, networkCgroup, credentialCgroup, memoryCgroup uint64
	endpoint, session, boot, sensor                           string
}

func (p profile) newEvent(pid uint32, monotonic uint64, received time.Time, random io.Reader) (events.Event, error) {
	eventID, err := events.NewUUID(random)
	if err != nil {
		return events.Event{}, err
	}
	return events.Event{
		SchemaVersion: events.Version, EventID: eventID, SessionID: p.session,
		Category: "process", Type: "process.exec", Action: "exec", Outcome: "success",
		Source: events.ExecSource, SensorVersion: p.sensor,
		ObservedAt:  received.UTC().Format(time.RFC3339Nano),
		Time:        events.CaptureTime{MonotonicNS: strconv.FormatUint(monotonic, 10), Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only"},
		Host:        events.Host{OS: "linux", Arch: "amd64", EndpointID: p.endpoint},
		Process:     events.Process{PID: pid},
		Extensions:  events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
		FieldStatus: make(map[string]string, 6),
	}, nil
}

func (p profile) normalize(o observation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	e, err := p.newEvent(o.pid, o.monotonic, received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	if o.flags&kindBits != 0 {
		return p.normalizeLifecycle(e, o)
	}
	if p.ancestry {
		missing := p.setParent(&e, o)
		if o.flags&hasStart != 0 {
			e.Process.EntityID = p.processKey(o.pid, o.start)
		} else {
			e.FieldStatus["process.entity_id"] = "unavailable"
			missing++
		}
		for _, path := range []string{"process.name", "process.exec_filename", "user.uid", "user.gid"} {
			e.FieldStatus[path] = "redacted"
		}
		return e, missing, nil
	}
	if !p.details {
		e.FieldStatus["process.ppid"] = "unsupported"
		for _, path := range []string{"process.entity_id", "process.name", "process.exec_filename", "user.uid", "user.gid"} {
			e.FieldStatus[path] = "redacted"
		}
		return e, 0, nil
	}
	p.setParent(&e, o)
	if o.flags&hasCreds != 0 {
		e.User = &events.User{UID: &o.uid, GID: &o.gid}
		e.Extensions.Linux.UserScope = "initial_user_namespace_real"
	} else {
		e.FieldStatus["user.uid"] = "unavailable"
		e.FieldStatus["user.gid"] = "unavailable"
	}
	if o.flags&hasStart != 0 {
		e.Process.EntityID = p.processKey(o.pid, o.start)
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

func (p profile) processKey(pid uint32, start uint64) string {
	key := fmt.Sprintf("%s/%s/%d/%d", p.endpoint, p.boot, pid, start)
	return fmt.Sprintf("%x", sha256.Sum256([]byte(key)))
}

func (p profile) normalizeLifecycle(e events.Event, o observation) (events.Event, uint64, error) {
	e.SchemaVersion = events.LifecycleVersion
	e.FieldStatus["process.name"] = "redacted"
	e.FieldStatus["user.uid"] = "redacted"
	e.FieldStatus["user.gid"] = "redacted"
	e.FieldStatus["process.exec_filename"] = "unsupported"
	var missing uint64
	if o.flags&hasStart != 0 {
		e.Process.EntityID = p.processKey(o.pid, o.start)
	} else {
		e.FieldStatus["process.entity_id"] = "unavailable"
		missing++
	}
	if o.flags&kindBits == processCreation {
		e.Type, e.Action, e.Source = "process.create", "create", events.CreationSource
		missing += p.setParent(&e, o)
	} else {
		e.Type, e.Action, e.Source, e.Outcome = "process.exit", "exit", events.TerminationSource, "observed"
		e.FieldStatus["process.ppid"] = "unsupported"
		if o.version == 3 {
			e.SchemaVersion = events.ExitStatusVersion
			switch signal := o.exitStatus & 127; {
			case o.flags&hasExitStatus == 0:
				e.FieldStatus["process.termination"] = "unavailable"
				missing++
			case signal != 0:
				e.Process.Termination = &events.Termination{Signal: &signal}
			default:
				code := o.exitStatus >> 8
				e.Process.Termination = &events.Termination{Code: &code}
			}
		}
	}
	return e, missing, nil
}

func (p profile) setParent(e *events.Event, o observation) uint64 {
	var missing uint64
	if o.flags&hasParent != 0 {
		e.Process.PPID = &o.ppid
	} else {
		e.FieldStatus["process.ppid"] = "unavailable"
		missing++
	}
	if o.version == 2 {
		e.SchemaVersion = events.AncestryVersion
		if o.flags&hasParentStart != 0 {
			e.Process.ParentEntityID = p.processKey(o.ppid, o.parentStart)
		} else {
			e.FieldStatus["process.parent_entity_id"] = "unavailable"
			missing++
		}
	}
	return missing
}

var errInvalidRecord = errors.New("invalid native record")

func (p profile) decodeAndNormalize(b []byte, received time.Time, random io.Reader) (events.Event, uint64, bool, error) {
	if len(b) == objectSize {
		e, missing, err := p.normalizeObject(b, received, random)
		return e, missing, false, err
	}
	if len(b) == syscallSize {
		e, missing, err := p.normalizeSyscall(b, received, random)
		return e, missing, false, err
	}
	if len(b) == fileRecordSize {
		o, err := decodeFile(b, p.fileCgroup)
		if err != nil || o.operation != 0 && !p.fileIO {
			return events.Event{}, 0, false, errInvalidRecord
		}
		e, missing, err := p.normalizeFile(o, received, random)
		return e, missing, false, err
	}
	if len(b) == networkRecordSize {
		o, err := decodeNetwork(b, p.networkCgroup)
		if err != nil || o.errno != 0 && !p.networkResults {
			return events.Event{}, 0, false, errInvalidRecord
		}
		e, missing, err := p.normalizeNetwork(o, received, random)
		return e, missing, false, err
	}
	if len(b) == credentialRecordSize {
		o, err := decodeCredentials(b, p.credentialCgroup)
		if err != nil {
			return events.Event{}, 0, false, errInvalidRecord
		}
		e, missing, err := p.normalizeCredentials(o, received, random)
		return e, missing, false, err
	}
	if len(b) == memoryRecordSize {
		o, err := decodeMemory(b, p.memoryCgroup)
		if err != nil {
			return events.Event{}, 0, false, errInvalidRecord
		}
		e, missing, err := p.normalizeMemory(o, received, random)
		return e, missing, false, err
	}
	if len(b) == activityRecordSize {
		o, err := decodeActivity(b, p.activityScopes)
		if err != nil {
			return events.Event{}, 0, false, errInvalidRecord
		}
		e, missing, err := p.normalizeActivity(o, received, random)
		return e, missing, false, err
	}
	o, err := decode(b, p.details || p.ancestry)
	if p.ancestry && o.flags&kindBits == 0 && (err != nil || o.version != 2 || !bytes.Equal(b[40:legacyRecordSize], make([]byte, legacyRecordSize-40)) || o.flags & ^(hasStart|hasParent|hasParentStart) != 0) {
		return events.Event{}, 0, false, errInvalidRecord
	}
	if err != nil || (!p.lifecycle && o.flags&kindBits != 0) {
		return events.Event{}, 0, false, errInvalidRecord
	}
	e, missing, err := p.normalize(o, received, random)
	return e, missing, o.flags&filenameTooLong != 0, err
}
