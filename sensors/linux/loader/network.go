//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
	"helios.local/edr/schema/events"
)

const networkObjectSHA256 = "2afddcb74aaa2d048d4c30b55884e4267c034495170631aecdcc16eab2017b07"
const networkRecordSize = 64

func attachNetwork(types *btf.Spec, obj *execObjects, ring uint32, cgroup uint64, results bool) (func() error, error) {
	var hook *btf.Func
	if err := types.TypeByName("inet_stream_connect", &hook); err != nil {
		return nil, &StageError{"network_btf", err}
	}
	proto, ok := hook.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 4 {
		return nil, &StageError{"network_btf", errors.New("incompatible stream connect prototype")}
	}
	ret, ok := btf.UnderlyingType(proto.Return).(*btf.Int)
	address, isPointer := btf.UnderlyingType(proto.Params[1].Type).(*btf.Pointer)
	if !ok || ret.Size != 4 || !isPointer {
		return nil, &StageError{"network_btf", errors.New("incompatible connect result or address")}
	}
	addressType, ok := btf.UnderlyingType(address.Target).(*btf.Struct)
	if !ok || addressType.Name != "sockaddr" {
		return nil, &StageError{"network_btf", errors.New("incompatible connect address type")}
	}
	if fmt.Sprintf("%x", sha256.Sum256(_NetworkBytes)) != networkObjectSHA256 {
		return nil, &StageError{"network_integrity", errors.New("embedded network object digest mismatch")}
	}
	spec, err := loadNetwork()
	if err != nil {
		return nil, &StageError{"network_object", err}
	}
	spec.Maps[networkMapEvents].MaxEntries = ring
	if err := spec.Variables[networkVarNetworkCgroup].Set(cgroup); err != nil {
		return nil, &StageError{"network_scope", err}
	}
	if results {
		if err := spec.Variables[networkVarNetworkResults].Set(uint32(1)); err != nil {
			return nil, &StageError{"network_results", err}
		}
	}
	var programs networkPrograms
	if err := spec.LoadAndAssign(&programs, obj.sharedOptions(types)); err != nil {
		return nil, &StageError{"network_load", err}
	}
	attached, err := link.AttachTracing(link.TracingOptions{Program: programs.ObserveNetworkConnect})
	if err != nil {
		return nil, cleanup(&StageError{"network_attach", err}, "network_program_close", programs.ObserveNetworkConnect.Close())
	}
	return func() error {
		return errors.Join(attached.Close(), programs.ObserveNetworkConnect.Close())
	}, nil
}

type networkObservation struct {
	monotonic, cgroup, start uint64
	pid, scope, errno        uint32
	port                     uint16
	addr                     netip.Addr
}

func decodeNetwork(b []byte, cgroup uint64) (networkObservation, error) {
	if len(b) != networkRecordSize ||
		binary.LittleEndian.Uint16(b[34:36]) != networkRecordSize || b[56] > 1 {
		return networkObservation{}, errors.New("invalid network record header")
	}
	version := binary.LittleEndian.Uint16(b[32:34])
	errno := binary.LittleEndian.Uint32(b[60:])
	if !((version == 1 && errno == 0) || (version == 2 && errno > 0 && errno <= 4095)) {
		return networkObservation{}, errors.New("invalid network return")
	}
	for _, v := range b[57:60] {
		if v != 0 {
			return networkObservation{}, errors.New("nonzero network record padding")
		}
	}
	o := networkObservation{errno: errno,
		monotonic: binary.LittleEndian.Uint64(b[:8]),
		cgroup:    binary.LittleEndian.Uint64(b[8:16]),
		start:     binary.LittleEndian.Uint64(b[16:24]),
		pid:       binary.LittleEndian.Uint32(b[24:28]),
		scope:     binary.LittleEndian.Uint32(b[28:32]),
		port:      binary.LittleEndian.Uint16(b[38:40]),
	}
	if cgroup == 0 || o.cgroup != cgroup || o.pid == 0 || o.pid > math.MaxInt32 ||
		o.port == 0 || (o.start != 0) != (b[56] != 0) {
		return networkObservation{}, errors.New("invalid or out-of-scope connect record")
	}
	switch binary.LittleEndian.Uint16(b[36:38]) {
	case unix.AF_INET:
		for _, v := range b[44:56] {
			if v != 0 {
				return networkObservation{}, errors.New("nonzero IPv4 padding")
			}
		}
		if o.scope != 0 {
			return networkObservation{}, errors.New("unexpected IPv4 scope")
		}
		o.addr = netip.AddrFrom4([4]byte(b[40:44]))
	case unix.AF_INET6:
		o.addr = netip.AddrFrom16([16]byte(b[40:56]))
	default:
		return networkObservation{}, errors.New("unsupported address family")
	}
	return o, nil
}

func (p profile) normalizeNetwork(o networkObservation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	e, err := p.newEvent(o.pid, o.monotonic, received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e.SchemaVersion, e.Category = events.NetworkVersion, "network"
	e.Type, e.Action, e.Source = "network.connect", "connect", events.NetworkSource
	family := "ipv6"
	if o.addr.Is4() {
		family = "ipv4"
	}
	e.Network = &events.Network{Family: family, PeerAddress: o.addr.String(), PeerPort: o.port, PeerScopeID: o.scope}
	if o.errno != 0 {
		e.SchemaVersion = events.NetworkResultVersion
		e.Type = "network.connect_result"
		e.Network.LinuxErrno = o.errno
		e.Outcome = events.ConnectOutcome(o.errno)
	}
	e.Extensions.Linux.CgroupID = strconv.FormatUint(o.cgroup, 10)
	missing := p.setScopedProcess(&e, o.pid, o.start)
	return e, missing, nil
}
