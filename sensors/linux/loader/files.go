//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"io/fs"
	"math"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"helios.local/edr/schema/events"
)

const fileObjectSHA256 = "0bebf0094a856358137262e9698961538cdf2c0b51ffd82e4b5c90a6f9d0f53a"
const fileRecordSize = 48

func openLabCgroup(name string) (*os.File, uint64, error) {
	if name == "." || len(name) > 256 || !fs.ValidPath(name) {
		return nil, 0, errors.New("expected a non-root cgroup v2 path")
	}
	root, err := os.OpenRoot("/sys/fs/cgroup")
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	cgroup, err := root.OpenFile(name, os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := cgroup.Stat()
	if err != nil {
		return nil, 0, errors.Join(err, cgroup.Close())
	}
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(cgroup.Fd()), &stat); err != nil {
		return nil, 0, errors.Join(err, cgroup.Close())
	}
	if stat.Type != unix.CGROUP2_SUPER_MAGIC {
		return nil, 0, errors.Join(errors.New("path is outside cgroup v2"), cgroup.Close())
	}
	unixStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || unixStat.Ino == 0 {
		return nil, 0, errors.Join(errors.New("cgroup identity unavailable"), cgroup.Close())
	}
	return cgroup, unixStat.Ino, nil
}

func attachFiles(types *btf.Spec, obj *execObjects, ring uint32, cgroup uint64, fileIO bool) (func() error, error) {
	var hook *btf.Func
	if err := types.TypeByName("do_filp_open", &hook); err != nil {
		return nil, &StageError{"file_btf", err}
	}
	proto, ok := hook.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 3 {
		return nil, &StageError{"file_btf", errors.New("incompatible file open prototype")}
	}
	ptr, ok := btf.UnderlyingType(proto.Return).(*btf.Pointer)
	if !ok {
		return nil, &StageError{"file_btf", errors.New("file result is not a pointer")}
	}
	fileType, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
	if !ok || fileType.Name != "file" {
		return nil, &StageError{"file_btf", errors.New("incompatible file return type")}
	}
	if fmt.Sprintf("%x", sha256.Sum256(_FilesBytes)) != fileObjectSHA256 {
		return nil, &StageError{"file_integrity", errors.New("embedded file object digest mismatch")}
	}
	spec, err := loadFiles()
	if err != nil {
		return nil, &StageError{"file_object", err}
	}
	spec.Maps[filesMapEvents].MaxEntries = ring
	if err := spec.Variables[filesVarFileCgroup].Set(cgroup); err != nil {
		return nil, &StageError{"file_scope", err}
	}
	var programs filesPrograms
	if fileIO {
		for _, name := range []string{"vfs_read", "vfs_write"} {
			if err := checkFileIOHook(types, name); err != nil {
				return nil, &StageError{"file_io_btf", err}
			}
		}
		if err := spec.LoadAndAssign(&programs, obj.sharedOptions(types)); err != nil {
			return nil, &StageError{"file_io_load", err}
		}
	} else {
		var openOnly struct {
			Open *ebpf.Program `ebpf:"observe_file_open"`
		}
		if err := spec.LoadAndAssign(&openOnly, obj.sharedOptions(types)); err != nil {
			return nil, &StageError{"file_load", err}
		}
		programs.ObserveFileOpen = openOnly.Open
	}
	loaded := []*ebpf.Program{programs.ObserveFileOpen}
	if fileIO {
		loaded = append(loaded, programs.ObserveFileRead, programs.ObserveFileWrite)
	}
	links := make([]link.Link, 0, len(loaded))
	closeAll := func() error {
		var err error
		for _, attached := range links {
			err = errors.Join(err, attached.Close())
		}
		for _, program := range loaded {
			err = errors.Join(err, program.Close())
		}
		return err
	}
	for _, program := range loaded {
		attached, err := link.AttachTracing(link.TracingOptions{Program: program})
		if err != nil {
			return nil, cleanup(&StageError{"file_attach", err}, "file_program_close", closeAll())
		}
		links = append(links, attached)
	}
	return closeAll, nil
}

func checkFileIOHook(types *btf.Spec, name string) error {
	var function *btf.Func
	if err := types.TypeByName(name, &function); err != nil {
		return err
	}
	proto, ok := function.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 4 {
		return errors.New("incompatible file I/O prototype")
	}
	result, ok := btf.UnderlyingType(proto.Return).(*btf.Int)
	ptr, pointer := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
	if !ok || result.Size != 8 || result.Encoding != btf.Signed || !pointer {
		return errors.New("incompatible file I/O result or argument")
	}
	file, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
	if !ok || file.Name != "file" {
		return errors.New("incompatible file I/O object type")
	}
	return nil
}

func (obj *execObjects) sharedOptions(types *btf.Spec) *ebpf.CollectionOptions {
	return &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: types},
		MapReplacements: map[string]*ebpf.Map{
			execMapEvents:   obj.Events,
			execMapCounters: obj.Counters,
		},
	}
}

type fileObservation struct {
	monotonic, inode, cgroup, start uint64
	pid, device                     uint32
	access, operation               byte
}

func decodeFile(b []byte, cgroup uint64) (fileObservation, error) {
	if len(b) != fileRecordSize || binary.LittleEndian.Uint16(b[42:44]) != fileRecordSize ||
		b[45] > 1 || b[46] > 2 || b[47] != 0 {
		return fileObservation{}, errors.New("invalid file record header")
	}
	version, op := binary.LittleEndian.Uint16(b[40:42]), b[46]
	if op == 0 && version != 1 || op != 0 && (version != 2 || b[44] != op-1) {
		return fileObservation{}, errors.New("invalid file record header")
	}
	o := fileObservation{
		monotonic: binary.LittleEndian.Uint64(b[:8]),
		inode:     binary.LittleEndian.Uint64(b[8:16]),
		cgroup:    binary.LittleEndian.Uint64(b[16:24]),
		start:     binary.LittleEndian.Uint64(b[24:32]),
		pid:       binary.LittleEndian.Uint32(b[32:36]),
		device:    binary.LittleEndian.Uint32(b[36:40]),
		access:    b[44],
		operation: op,
	}
	if cgroup == 0 || o.cgroup != cgroup || o.inode == 0 || o.pid == 0 ||
		o.pid > math.MaxInt32 || o.access > 2 || (o.start != 0) != (b[45] != 0) {
		return fileObservation{}, errors.New("invalid or out-of-scope file record")
	}
	return o, nil
}

func (p profile) normalizeFile(o fileObservation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	e, err := p.newEvent(o.pid, o.monotonic, received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e.SchemaVersion, e.Category = events.FileVersion, "file"
	e.Type, e.Action, e.Source = "file.open", "open", events.FileSource
	switch o.operation {
	case 1:
		e.SchemaVersion = events.FileIOVersion
		e.Type, e.Action, e.Source = "file.read", "read", events.FileReadSource
	case 2:
		e.SchemaVersion = events.FileIOVersion
		e.Type, e.Action, e.Source = "file.write", "write", events.FileWriteSource
	}
	major, minor := o.device>>20, o.device&((1<<20)-1)
	e.File = &events.File{
		Inode:       strconv.FormatUint(o.inode, 10),
		DeviceMajor: &major,
		DeviceMinor: &minor,
		Access:      [3]string{"read", "write", "read_write"}[o.access],
	}
	e.Extensions.Linux.CgroupID = strconv.FormatUint(o.cgroup, 10)
	missing := p.setScopedProcess(&e, o.pid, o.start)
	return e, missing, nil
}

func (p profile) setScopedProcess(e *events.Event, pid uint32, start uint64) uint64 {
	for _, path := range []string{"process.name", "process.exec_filename", "user.uid", "user.gid"} {
		e.FieldStatus[path] = "redacted"
	}
	e.FieldStatus["process.ppid"] = "unsupported"
	if start != 0 {
		e.Process.EntityID = p.processKey(pid, start)
		return 0
	}
	e.FieldStatus["process.entity_id"] = "unavailable"
	return 1
}
