package loader

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"helios.local/edr/schema/events"
)

const objectsSHA256 = "b868c5f3b0bce4efb2f01ca03b52c9fa0b6019dfe1262fd81057c9f3cd9b0e85"
const objectSize = 72

type objectScopes struct{ files, sockets, context, evidence, tcpFlow uint64 }

func (s objectScopes) scope(tag uint32) uint64 {
	switch {
	case tag >= 1 && tag <= 8:
		return s.files
	case tag >= 9 && tag <= 20 || tag == 36:
		return s.sockets
	case tag >= 21 && tag <= 25:
		return s.context
	case tag == 37:
		return s.tcpFlow
	case tag >= 26 && tag <= 35:
		return s.evidence
	}
	return 0
}

// Indexed exactly as the object ABI. Check each consumed pointer against
// kernel BTF and refuse a changed argument count or return slot.
var objectPrototypes = [...]struct {
	argc     int
	pointers string
}{
	{}, {1, "0renamedata"}, {4, "2dentry"}, {5, "0dentry"}, {4, "1dentry 2iattr"},
	{5, "0file"}, {5, "0file"}, {4, "0file"}, {4, "0file"},
	{3, "0socket"}, {3, "0socket"}, {2, "0socket"}, {4, "1socket"}, {2, "0socket"},
	{3, "0sock"}, {3, "0socket"}, {2, "0sock"}, {4, "0socket"},
	{3, "0socket"}, {4, "0socket"}, {4, "0socket"},
	{1, "0cred"}, {1, "0cred"}, {1, "0cred"}, {6, "0file"}, {2, "0task_struct 1nsproxy"},
	{2, "0file"}, {2, "0inode"}, {3, ""}, {3, "0kern_ipc_perm"}, {5, "0task_struct"}, {2, "0cred 1group_info"}, {3, "0sock"}, {5, "0sock"}, {4, "1sockaddr"}, {1, ""}, {3, "0sock"}, {2, "0sock"},
}

func checkObjectHook(types *btf.Spec, tag uint32, h events.ObjectHook) error {
	var fn *btf.Func
	if err := types.TypeByName(h.Function, &fn); err != nil {
		return err
	}
	p, ok := fn.Type.(*btf.FuncProto)
	expected := objectPrototypes[tag]
	if !ok || len(p.Params) != expected.argc {
		return errors.New("incompatible argument count")
	}
	for _, field := range strings.Fields(expected.pointers) {
		ptr, ok := btf.UnderlyingType(p.Params[field[0]-'0'].Type).(*btf.Pointer)
		if !ok {
			return errors.New("expected pointer")
		}
		st, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
		if !ok || st.Name != field[1:] {
			return errors.New("incompatible argument type")
		}
	}
	if h.Type == events.TCPFlowType {
		arg, ok := btf.UnderlyingType(p.Params[1].Type).(*btf.Int)
		if !ok || arg.Size != 4 || arg.Encoding != btf.Signed {
			return errors.New("incompatible TCP state argument")
		}
	}
	if h.Phase == "fexit" {
		width, encoding := uint32(4), btf.Signed
		if tag <= 8 {
			width = 8
		}
		if tag == 24 {
			width, encoding = 8, btf.Unsigned
			for _, i := range []int{2, 3, 4} {
				arg, ok := btf.UnderlyingType(p.Params[i].Type).(*btf.Int)
				if !ok || arg.Size != 8 || arg.Encoding != btf.Unsigned {
					return errors.New("incompatible mapping argument")
				}
			}
		}
		r, ok := btf.UnderlyingType(p.Return).(*btf.Int)
		if !ok || r.Size != width || r.Encoding != encoding {
			return errors.New("incompatible result")
		}
	}
	return nil
}

func attachObjects(types *btf.Spec, obj *execObjects, ring uint32, scopes objectScopes) (func() error, error) {
	if scopes == (objectScopes{}) {
		return func() error { return nil }, nil
	}
	if fmt.Sprintf("%x", sha256.Sum256(_ObjectsBytes)) != objectsSHA256 {
		return nil, errors.New("activity object mismatch")
	}
	spec, err := loadObjects()
	if err != nil {
		return nil, err
	}
	spec.Maps[objectsMapEvents].MaxEntries = ring
	for variable, value := range map[string]uint64{objectsVarMutationScope: scopes.files, objectsVarSocketScope: scopes.sockets, objectsVarEvidenceScope: scopes.evidence, objectsVarContextScope: scopes.context, objectsVarTcpFlowScope: scopes.tcpFlow} {
		if err := spec.Variables[variable].Set(value); err != nil {
			return nil, err
		}
	}
	selected := map[string]bool{}
	var names []string
	for i := 1; i < len(objectPrototypes); i++ {
		tag := uint32(i)
		if scopes.scope(tag) == 0 {
			continue
		}
		h, ok := events.LookupObjectHook(tag)
		if !ok {
			return nil, errors.New("unmapped activity tag")
		}
		if err := checkObjectHook(types, tag, h); err != nil {
			return nil, fmt.Errorf("%s: %w", h.Function, err)
		}
		found := ""
		for name, p := range spec.Programs {
			if p.SectionName == h.Phase+"/"+h.Function {
				if found != "" {
					return nil, errors.New("duplicate activity program")
				}
				found = name
			}
		}
		if found == "" {
			return nil, errors.New("missing activity program")
		}
		selected[found] = true
		names = append(names, found)
	}
	for name := range spec.Programs {
		if !selected[name] {
			delete(spec.Programs, name)
		}
	}
	if scopes.tcpFlow == 0 {
		delete(spec.Maps, objectsMapTcpOrigins)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, *obj.sharedOptions(types))
	if err != nil {
		return nil, err
	}
	var links []link.Link
	closeAll := func() error {
		var err error
		for i := len(links) - 1; i >= 0; i-- {
			err = errors.Join(err, links[i].Close())
		}
		coll.Close()
		return err
	}
	for _, name := range names {
		l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[name]})
		if err != nil {
			return nil, errors.Join(err, closeAll())
		}
		links = append(links, l)
	}
	return closeAll, nil
}

func (p profile) normalizeObject(raw []byte, received time.Time, random io.Reader) (events.Event, uint64, error) {
	le := binary.LittleEndian
	invalid := func() (events.Event, uint64, error) { return events.Event{}, 0, errInvalidRecord }
	if len(raw) != objectSize || le.Uint16(raw[58:]) != objectSize || le.Uint32(raw[68:]) != 0 {
		return invalid()
	}
	version := le.Uint16(raw[56:])
	tag := le.Uint32(raw[36:])
	extendedNamespace := version == 2 && tag == 25
	if !extendedNamespace && (version != 1 || le.Uint64(raw[60:]) != 0) {
		return invalid()
	}
	scope, value := le.Uint64(raw[8:]), le.Uint64(raw[24:])
	pid := le.Uint32(raw[32:])
	a, b, c, d := le.Uint32(raw[40:]), le.Uint32(raw[44:]), le.Uint32(raw[48:]), le.Uint32(raw[52:])
	h, ok := events.LookupObjectHook(tag)
	if !ok || scope == 0 || scope != p.objects.scope(tag) || pid == 0 || pid > math.MaxInt32 {
		return invalid()
	}
	e, err := p.newEvent(pid, le.Uint64(raw), received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e.SchemaVersion, e.Type, e.Action, e.Outcome, e.Source = events.ObjectVersion, h.Type, h.Action, h.Outcome(), h.Source()
	e.Category, _, _ = strings.Cut(h.Type, ".")
	e.Extensions.Linux.CgroupID = strconv.FormatUint(scope, 10)
	if h.Type == events.TCPFlowType {
		opened := uint64(d)<<32 | uint64(c)
		if opened == 0 || opened > le.Uint64(raw) || value == 0 {
			return invalid()
		}
		e.SchemaVersion = events.ExtendedActivityVersion
		e.Evidence = &events.Evidence{Flow: &events.TCPFlow{
			Cookie: strconv.FormatUint(value, 10), OpenedNS: strconv.FormatUint(opened, 10),
			Previous: a, Next: b,
		}}
	} else if tag >= 26 && tag <= 35 {
		e.SchemaVersion = events.EvidenceVersion
		x := new(events.Evidence)
		e.Evidence = x
		switch tag {
		case 26, 27:
			if b|c|d != 0 {
				return invalid()
			}
			major, minor := a>>20, a&0xfffff
			x.File = &events.FileActivity{Inode: strconv.FormatUint(value, 10), Major: &major, Minor: &minor}
		case 28, 29:
			if value != 0 || b|c|d != 0 {
				return invalid()
			}
			if tag == 28 {
				x.BPFCommand = &a
			} else {
				x.SharedMemoryID = &a
			}
		case 30:
			if value != 0 || c|d != 0 {
				return invalid()
			}
			x.Remote = &events.RemoteAccess{TargetPID: a, Requested: b}
		case 31:
			if value > 65536 {
				return invalid()
			}
			ids := []uint32{a, b, c, d}
			count := uint32(value)
			n := min(count, 4)
			for _, unused := range ids[n:] {
				if unused != 0 {
					return invalid()
				}
			}
			x.Groups = &events.GroupRequest{Count: &count, IDs: ids[:n], Truncated: count > 4}
		case 34:
			if value != 0 || a|b|c|d != 0 {
				return invalid()
			}
			x.Observation = "system_bus_path_match"
		case 35:
			if value == 0 || a == 0 || b|c|d != 0 {
				return invalid()
			}
			x.Observation = "leader_exit_entry"
			e.Process.PPID = &a
			e.Process.ParentEntityID = p.processKey(a, value)
		case 32, 33:
			if c > 65535 || d > 65535 {
				return invalid()
			}
			x.TCP = &events.TCPTransfer{Family: map[uint32]string{2: "ipv4", 10: "ipv6"}[a], Bytes: b, Local: uint16(c), Peer: uint16(d)}
			if value != 0 {
				x.TCP.Cookie = strconv.FormatUint(value, 10)
			}
		}
	} else {
		switch h.Type {
		case "file.operation":
			if c != 0 || d != 0 || tag < 4 && b != 0 {
				return invalid()
			}
			major, minor := a>>20, a&0xfffff
			e.FileActivity = &events.FileActivity{Inode: strconv.FormatUint(value, 10), Major: &major, Minor: &minor}
			if tag == 4 {
				e.FileActivity.RequestedMask = &b
			} else if tag > 4 {
				e.FileActivity.Bytes = &b
			}
		case "network.socket":
			if c > 65535 || d > 65535 || value > math.MaxInt32 {
				return invalid()
			}
			e.SocketActivity = &events.SocketActivity{Family: map[uint32]string{2: "ipv4", 10: "ipv6"}[a], Protocol: map[uint32]string{6: "tcp", 17: "udp"}[b], LocalPort: uint16(c), ConnectedPort: uint16(d)}
			if tag == 14 || tag == 15 || tag == 36 {
				n := uint32(value)
				e.SocketActivity.ResultBytes = &n
			} else if value != 0 {
				return invalid()
			}
		case "ipc.unix_socket":
			if value != 0 || b|c|d != 0 {
				return invalid()
			}
			e.SocketActivity = &events.SocketActivity{Family: "unix", Protocol: map[uint32]string{1: "stream", 2: "datagram", 5: "seqpacket"}[a]}
		case "process.credential_context":
			if value != 0 {
				return invalid()
			}
			e.CredentialActivity = &events.CredentialActivity{PreviousEUID: &a, TargetEUID: &b, PreviousGroups: &c, TargetGroups: &d}
		case "memory.mapping":
			if b > 1 || c|d != 0 {
				return invalid()
			}
			e.Mapping = &events.Mapping{Length: strconv.FormatUint(value, 10), RWX: &a, Backing: [2]string{"other", "anonymous"}[b]}
		case "namespace.switch":
			e.NamespaceSet = &events.NamespaceSet{Mount: a, IPC: b, Network: c, UTS: d}
			if extendedNamespace {
				e.SchemaVersion = events.ExtendedActivityVersion
				e.NamespaceSet.Cgroup = uint32(value)
				e.NamespaceSet.PIDForChildren = uint32(value >> 32)
				e.NamespaceSet.Time = le.Uint32(raw[60:])
				e.NamespaceSet.TimeForChildren = le.Uint32(raw[64:])
			} else if value != 0 {
				return invalid()
			}
		default:
			return invalid()
		}
	}
	missing := p.setScopedProcess(&e, pid, le.Uint64(raw[16:]))
	if tag == 35 {
		delete(e.FieldStatus, "process.ppid")
	}
	if err := e.Validate(); err != nil {
		return invalid()
	}
	return e, missing, nil
}
