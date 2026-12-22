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
	"strings"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"helios.local/edr/schema/events"
)

const syscallSHA256 = "46448c210158f1ff962206445b6476088f0108239b2a51fcdba71214ae9ef8cf"
const syscallSize = 40

var syscallHooks = events.SyscallNames()
var extendedHooks = events.EvidenceSyscalls()

func resultFormat(name, text string) bool {
	seenName, seenReturn := false, false
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "name:") {
			if seenName || strings.TrimSpace(strings.TrimPrefix(line, "name:")) != name {
				return false
			}
			seenName = true
		}
		fields := strings.Split(line, ";")
		if strings.Join(strings.Fields(fields[0]), " ") == "field:long ret" {
			if seenReturn || len(fields) < 4 || strings.TrimSpace(fields[1]) != "offset:16" || strings.TrimSpace(fields[2]) != "size:8" || strings.TrimSpace(fields[3]) != "signed:1" {
				return false
			}
			seenReturn = true
		}
	}
	return seenName && seenReturn
}

func attachSyscalls(types *btf.Spec, obj *execObjects, ring uint32, scope uint64, extended bool) (func() error, error) {
	if scope == 0 {
		return func() error { return nil }, nil
	}
	if fmt.Sprintf("%x", sha256.Sum256(_SyscallsBytes)) != syscallSHA256 {
		return nil, &StageError{"syscall_integrity", errors.New("object mismatch")}
	}
	hooks := syscallHooks
	if extended {
		hooks = extendedHooks
	}
	for _, hook := range hooks {
		name := "sys_exit_" + hook
		raw, err := readSmall("/sys/kernel/tracing/events/syscalls/"+name+"/format", 8192)
		if err != nil || !resultFormat(name, raw) {
			return nil, &StageError{"syscall_metadata", errors.Join(errors.New("incompatible "+name), err)}
		}
	}
	spec, err := loadSyscalls()
	if err != nil {
		return nil, &StageError{"syscall_object", err}
	}
	spec.Maps[syscallsMapEvents].MaxEntries = ring
	if err := spec.Variables[syscallsVarResultScope].Set(scope); err != nil {
		return nil, &StageError{"syscall_scope", err}
	}
	var programs syscallsPrograms
	if err := spec.LoadAndAssign(&programs, obj.sharedOptions(types)); err != nil {
		return nil, &StageError{"syscall_load", err}
	}
	var links []link.Link
	closeAll := func() error {
		var err error
		for i := len(links) - 1; i >= 0; i-- {
			err = errors.Join(err, links[i].Close())
		}
		return errors.Join(err, programs.ObserveResult.Close())
	}
	for i, hook := range hooks {
		attached, err := link.Tracepoint("syscalls", "sys_exit_"+hook, programs.ObserveResult, &link.TracepointOptions{Cookie: uint64(i + 1)})
		if err != nil {
			return nil, cleanup(&StageError{"syscall_attach", err}, "syscall_detach", closeAll())
		}
		links = append(links, attached)
	}
	return closeAll, nil
}

func (p profile) normalizeSyscall(b []byte, received time.Time, random io.Reader) (events.Event, uint64, error) {
	le := binary.LittleEndian
	if len(b) != syscallSize || le.Uint16(b[36:]) != 1 || le.Uint16(b[38:]) != syscallSize || p.syscallCgroup == 0 || le.Uint64(b[8:]) != p.syscallCgroup {
		return events.Event{}, 0, errInvalidRecord
	}
	pid, cookie, neg := le.Uint32(b[24:]), le.Uint32(b[28:]), le.Uint32(b[32:])
	hooks := syscallHooks
	if p.objects.evidence == p.syscallCgroup {
		hooks = extendedHooks
	}
	if pid == 0 || pid > math.MaxInt32 || cookie == 0 || cookie > uint32(len(hooks)) || neg > 4095 {
		return events.Event{}, 0, errInvalidRecord
	}
	e, err := p.newEvent(pid, le.Uint64(b), received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	name := hooks[cookie-1]
	e.SchemaVersion, e.Category, e.Type = events.SyscallVersion, "system", "system.syscall_result"
	if cookie > uint32(len(syscallHooks)) {
		e.SchemaVersion = events.EvidenceVersion
	}
	e.Syscall = &events.SyscallResult{Name: name, NegativeReturn: neg}
	e.Action, e.Source, e.Outcome = name, "linux.syscalls.sys_exit_"+name, e.Syscall.Outcome()
	e.Extensions.Linux.CgroupID = strconv.FormatUint(p.syscallCgroup, 10)
	return e, p.setScopedProcess(&e, pid, le.Uint64(b[16:])), nil
}
