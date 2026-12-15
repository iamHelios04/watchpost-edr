//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"helios.local/edr/schema/events"
)

const memoryObjectSHA256 = "d1285ca7ddbf82062d458c6ddfa6b784d1b7a1ec76cc1716f4883faa4d6772a6"
const memoryRecordSize = 56

func attachMemory(types *btf.Spec, obj *execObjects, ring uint32, cgroup uint64) (func() error, error) {
	var hook *btf.Func
	if err := types.TypeByName("do_mprotect_pkey", &hook); err != nil {
		return nil, &StageError{"memory_btf", err}
	}
	proto, ok := hook.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 4 {
		return nil, &StageError{"memory_btf", errors.New("incompatible memory protection prototype")}
	}
	for i, t := range []btf.Type{proto.Params[0].Type, proto.Params[1].Type, proto.Params[2].Type, proto.Params[3].Type, proto.Return} {
		n, ok := btf.UnderlyingType(t).(*btf.Int)
		if !ok || n.Size != [5]uint32{8, 8, 8, 4, 4}[i] {
			return nil, &StageError{"memory_btf", errors.New("incompatible memory protection arguments")}
		}
	}
	if fmt.Sprintf("%x", sha256.Sum256(_MemoryBytes)) != memoryObjectSHA256 {
		return nil, &StageError{"memory_integrity", errors.New("embedded memory object digest mismatch")}
	}
	spec, err := loadMemory()
	if err != nil {
		return nil, &StageError{"memory_object", err}
	}
	spec.Maps[memoryMapEvents].MaxEntries = ring
	if err := spec.Variables[memoryVarMemoryCgroup].Set(cgroup); err != nil {
		return nil, &StageError{"memory_scope", err}
	}
	var programs memoryPrograms
	if err := spec.LoadAndAssign(&programs, obj.sharedOptions(types)); err != nil {
		return nil, &StageError{"memory_load", err}
	}
	attached, err := link.AttachTracing(link.TracingOptions{Program: programs.ObserveMemoryProtection})
	if err != nil {
		return nil, cleanup(&StageError{"memory_attach", err}, "memory_program_close", programs.ObserveMemoryProtection.Close())
	}
	return func() error {
		return errors.Join(attached.Close(), programs.ObserveMemoryProtection.Close())
	}, nil
}

type memoryObservation struct {
	capture, scope, start, length uint64
	pid, protection               uint32
}

func decodeMemory(b []byte, scope uint64) (memoryObservation, error) {
	if len(b) != memoryRecordSize || binary.LittleEndian.Uint16(b[40:42]) != 1 ||
		binary.LittleEndian.Uint16(b[42:44]) != memoryRecordSize ||
		binary.LittleEndian.Uint32(b[44:48]) != 0 || binary.LittleEndian.Uint64(b[48:56]) != 0 {
		return memoryObservation{}, errors.New("invalid memory record header")
	}
	var o memoryObservation
	o.capture = binary.LittleEndian.Uint64(b[:8])
	o.scope = binary.LittleEndian.Uint64(b[8:16])
	o.start = binary.LittleEndian.Uint64(b[16:24])
	o.length = binary.LittleEndian.Uint64(b[24:32])
	o.pid = binary.LittleEndian.Uint32(b[32:36])
	o.protection = binary.LittleEndian.Uint32(b[36:40])
	if scope == 0 || o.scope != scope || o.length == 0 || o.pid == 0 || o.pid > math.MaxInt32 ||
		!events.ValidMemoryProtection(o.protection) {
		return memoryObservation{}, errors.New("invalid or out-of-scope memory observation")
	}
	return o, nil
}

func (p profile) normalizeMemory(o memoryObservation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	e, err := p.newEvent(o.pid, o.capture, received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e.SchemaVersion, e.Category = events.MemoryVersion, "memory"
	e.Type, e.Action, e.Source = "memory.protect", "protect", events.MemorySource
	e.Memory = &events.Memory{Length: strconv.FormatUint(o.length, 10), RequestedProtection: &o.protection}
	e.Extensions.Linux.CgroupID = strconv.FormatUint(o.scope, 10)
	return e, p.setScopedProcess(&e, o.pid, o.start), nil
}
