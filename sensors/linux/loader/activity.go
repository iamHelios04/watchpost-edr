//go:build linux && amd64

package loader

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"helios.local/edr/schema/events"
)

const activitySHA256 = "8f4b2a802339d811c373540f3b30649b0f693feeec2b966228b6169025689076"
const activityRecordSize = 88

const (
	ipcPair = 1 + iota
	utsCreated
	moduleFormed
	moduleTeardown
	netnsCreated
	ipcPipe
)

type activityScopes struct {
	ipc, namespace, module, netns, pipe uint64
}

func attachActivity(types *btf.Spec, obj *execObjects, ring uint32, scopes activityScopes) (func() error, error) {
	if scopes == (activityScopes{}) {
		return func() error { return nil }, nil
	}
	if fmt.Sprintf("%x", sha256.Sum256(_ActivityBytes)) != activitySHA256 {
		return nil, &StageError{"activity_integrity", errors.New("embedded activity object digest mismatch")}
	}
	spec, err := loadActivity()
	if err != nil {
		return nil, &StageError{"activity_object", err}
	}
	spec.Maps[activityMapEvents].MaxEntries = ring
	for name, scope := range map[string]uint64{
		activityVarIpcScope: scopes.ipc, activityVarNamespaceScope: scopes.namespace, activityVarModuleScope: scopes.module,
		activityVarNetnsScope: scopes.netns, activityVarPipeScope: scopes.pipe,
	} {
		if err := spec.Variables[name].Set(scope); err != nil {
			return nil, &StageError{"activity_scope", err}
		}
	}
	hooks := []struct {
		program    string
		scope      uint64
		tracepoint string
		params     int
		length     uint32
	}{
		{activityProgObserveSocketpair, scopes.ipc, "", 4, 4},
		{activityProgObservePipe, scopes.pipe, "", 2, 0},
		{activityProgObserveUtsUnshare, scopes.namespace, "", 1, 8},
		{activityProgObserveNetnsUnshare, scopes.netns, "", 1, 8},
		{activityProgObserveModuleFormed, scopes.module, "module_load", 0, 0},
		{activityProgObserveModuleTeardown, scopes.module, "module_free", 0, 0},
	}
	for _, h := range hooks {
		if h.scope == 0 {
			delete(spec.Programs, h.program)
			continue
		}
		if h.params != 0 {
			var hook *btf.Func
			if err := types.TypeByName(spec.Programs[h.program].AttachTo, &hook); err != nil {
				return nil, &StageError{"activity_btf", err}
			}
			proto, ok := hook.Type.(*btf.FuncProto)
			if !ok || len(proto.Params) != h.params {
				return nil, &StageError{"activity_btf", errors.New("incompatible activity hook prototype")}
			}
			arg, argOK := btf.UnderlyingType(proto.Params[0].Type).(*btf.Int)
			ret, retOK := btf.UnderlyingType(proto.Return).(*btf.Int)
			if h.program == activityProgObservePipe {
				pointer, ok := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
				flags, flagsOK := btf.UnderlyingType(proto.Params[1].Type).(*btf.Int)
				if !ok || !flagsOK || flags.Size != 4 || !retOK || ret.Size != 4 {
					return nil, &StageError{"activity_btf", errors.New("incompatible pipe arguments or return")}
				}
				fd, ok := btf.UnderlyingType(pointer.Target).(*btf.Int)
				if !ok || fd.Size != 4 {
					return nil, &StageError{"activity_btf", errors.New("incompatible pipe descriptor type")}
				}
				continue
			}
			if !argOK || !retOK || arg.Size != h.length || ret.Size != 4 {
				return nil, &StageError{"activity_btf", errors.New("incompatible activity hook argument or return")}
			}
			if h.params == 4 {
				socketType, ok := btf.UnderlyingType(proto.Params[1].Type).(*btf.Int)
				if !ok || socketType.Size != 4 {
					return nil, &StageError{"activity_btf", errors.New("incompatible socket type argument")}
				}
			}
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, *obj.sharedOptions(types))
	if err != nil {
		return nil, &StageError{"activity_load", err}
	}
	var links []link.Link
	closeAll := func() error {
		var err error
		for i := len(links) - 1; i >= 0; i-- {
			err = errors.Join(err, links[i].Close())
		}
		for name, program := range coll.Programs {
			err = errors.Join(err, program.Close())
			delete(coll.Programs, name)
		}
		for name, m := range coll.Maps {
			err = errors.Join(err, m.Close())
			delete(coll.Maps, name)
		}
		return err
	}
	for _, h := range hooks {
		if h.scope == 0 {
			continue
		}
		program := coll.Programs[h.program]
		var attached link.Link
		if h.tracepoint != "" {
			attached, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: h.tracepoint, Program: program})
		} else {
			attached, err = link.AttachTracing(link.TracingOptions{Program: program})
		}
		if err != nil {
			return nil, cleanup(&StageError{"activity_attach", err}, "activity_close", closeAll())
		}
		links = append(links, attached)
	}
	return closeAll, nil
}

type activityObservation struct {
	clock, scope, start uint64
	pid, value          uint32
	kind                byte
	name                string
}

func decodeActivity(b []byte, scopes activityScopes) (activityObservation, error) {
	if len(b) != activityRecordSize || binary.LittleEndian.Uint16(b[32:34]) != 1 ||
		binary.LittleEndian.Uint16(b[34:36]) != activityRecordSize || b[37] != 0 || b[38] != 0 || b[39] != 0 {
		return activityObservation{}, errors.New("invalid activity record header")
	}
	o := activityObservation{
		clock: binary.LittleEndian.Uint64(b[:8]), scope: binary.LittleEndian.Uint64(b[8:16]),
		start: binary.LittleEndian.Uint64(b[16:24]), pid: binary.LittleEndian.Uint32(b[24:28]),
		value: binary.LittleEndian.Uint32(b[28:32]), kind: b[36],
	}
	var scope uint64
	var valid bool
	switch o.kind {
	case ipcPipe:
		scope, valid = scopes.pipe, o.value == 0
	case ipcPair:
		scope, valid = scopes.ipc, o.value == 1 || o.value == 2 || o.value == 5
	case utsCreated:
		scope, valid = scopes.namespace, o.value > 0
	case netnsCreated:
		scope, valid = scopes.netns, o.value > 0
	case moduleFormed, moduleTeardown:
		scope, valid = scopes.module, o.value == 0
		o.name = boundedText(b[40:])
		if !events.ValidModuleName(o.name) {
			o.name = ""
		}
	}
	var empty [48]byte
	if !valid || scope == 0 || o.scope != scope || o.pid == 0 || o.pid > math.MaxInt32 ||
		(o.kind != moduleFormed && o.kind != moduleTeardown && !bytes.Equal(b[40:], empty[:])) {
		return activityObservation{}, errors.New("invalid or out-of-scope activity")
	}
	return o, nil
}

func (p profile) normalizeActivity(o activityObservation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	e, err := p.newEvent(o.pid, o.clock, received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e.SchemaVersion = events.ActivityVersion
	e.Extensions.Linux.CgroupID = strconv.FormatUint(o.scope, 10)
	missing := p.setScopedProcess(&e, o.pid, o.start)
	switch o.kind {
	case ipcPipe:
		e.SchemaVersion = events.PipeVersion
		e.Category, e.Type, e.Action, e.Source = "ipc", "ipc.pipe", "create", events.PipeSource
	case ipcPair:
		e.Category, e.Type, e.Action, e.Source = "ipc", "ipc.socketpair", "create", events.IPCSource
		e.IPC = &events.IPC{SocketType: map[uint32]string{1: "stream", 2: "datagram", 5: "seqpacket"}[o.value]}
	case utsCreated:
		e.Category, e.Type, e.Action, e.Source = "namespace", "namespace.uts_create", "create", events.NamespaceSource
		e.Namespace = &events.Namespace{Inode: o.value}
	case netnsCreated:
		e.SchemaVersion = events.NetNSVersion
		e.Category, e.Type, e.Action, e.Source = "namespace", "namespace.net_create", "create", events.NamespaceSource
		e.Namespace = &events.Namespace{Inode: o.value}
	case moduleFormed, moduleTeardown:
		e.Category, e.Type, e.Outcome = "kernel", "kernel.module_lifecycle", "observed"
		e.Action, e.Source = "formed", events.ModuleFormedSource
		if o.kind == moduleTeardown {
			e.Action, e.Source = "teardown", events.ModuleTeardownSource
		}
		e.Module = &events.Module{Name: o.name}
		if o.name == "" {
			e.FieldStatus["module.name"] = "unavailable"
			missing++
		}
	}
	return e, missing, nil
}
