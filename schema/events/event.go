// Package events defines the portable JSON envelope and the Linux exec profile.
package events

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Version                   = "0.2"
	LifecycleVersion          = "0.3"
	AncestryVersion           = "0.4"
	FileVersion               = "0.5"
	NetworkVersion            = "0.6"
	CredentialVersion         = "0.7"
	MemoryVersion             = "0.8"
	ActivityVersion           = "0.9"
	ExitStatusVersion         = "0.10"
	FileIOVersion             = "0.11"
	NetNSVersion              = "0.12"
	PipeVersion               = "0.13"
	ExtendedCredentialVersion = "0.14"
	NetworkResultVersion      = "0.15"
	MaxLine                   = 4096
	ExecSource                = "linux.sched.sched_process_exec"
	CreationSource            = "linux.sched.sched_process_fork"
	TerminationSource         = "linux.taskstats_exit"
	FileSource                = "linux.vfs.do_filp_open"
	FileReadSource            = "linux.vfs.vfs_read"
	FileWriteSource           = "linux.vfs.vfs_write"
	NetworkSource             = "linux.inet_stream_connect"
	CredentialSource          = "linux.credentials.commit_creds"
	MemorySource              = "linux.memory.do_mprotect_pkey"
	IPCSource                 = "linux.socket.__sys_socketpair"
	PipeSource                = "linux.pipe.do_pipe2"
	NamespaceSource           = "linux.namespace.ksys_unshare"
	ModuleFormedSource        = "linux.module.module_load"
	ModuleTeardownSource      = "linux.module.module_free"
)

type Event struct {
	Evidence           *Evidence           `json:"evidence,omitempty"`
	FileActivity       *FileActivity       `json:"file_activity,omitempty"`
	SocketActivity     *SocketActivity     `json:"socket_activity,omitempty"`
	CredentialActivity *CredentialActivity `json:"credential_activity,omitempty"`
	Mapping            *Mapping            `json:"mapping,omitempty"`
	NamespaceSet       *NamespaceSet       `json:"target_namespaces,omitempty"`

	Syscall       *SyscallResult        `json:"syscall,omitempty"`
	SchemaVersion string                `json:"schema_version"`
	EventID       string                `json:"event_id"`
	SessionID     string                `json:"session_id"`
	Category      string                `json:"category"`
	Type          string                `json:"type"`
	Action        string                `json:"action"`
	Outcome       string                `json:"outcome"`
	Source        string                `json:"source"`
	SensorVersion string                `json:"sensor_version"`
	ObservedAt    string                `json:"observed_at"`
	Time          CaptureTime           `json:"time"`
	Host          Host                  `json:"host"`
	Process       Process               `json:"process"`
	IPC           *IPC                  `json:"ipc,omitempty"`
	Namespace     *Namespace            `json:"namespace,omitempty"`
	Module        *Module               `json:"module,omitempty"`
	Memory        *Memory               `json:"memory,omitempty"`
	Credentials   *CredentialTransition `json:"credentials,omitempty"`
	Network       *Network              `json:"network,omitempty"`
	File          *File                 `json:"file,omitempty"`
	User          *User                 `json:"user,omitempty"`
	Extensions    Extensions            `json:"extensions"`
	FieldStatus   map[string]string     `json:"field_status"`
}

type CaptureTime struct {
	MonotonicNS string `json:"monotonic_ns"`
	Clock       string `json:"clock"`
	Quality     string `json:"quality"`
}

type Host struct {
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	EndpointID string `json:"endpoint_id,omitempty"`
}

type Process struct {
	PID            uint32       `json:"pid"`
	PPID           *uint32      `json:"ppid,omitempty"`
	EntityID       string       `json:"entity_id,omitempty"`
	ParentEntityID string       `json:"parent_entity_id,omitempty"`
	Name           string       `json:"name,omitempty"`
	ExecFilename   string       `json:"exec_filename,omitempty"`
	Termination    *Termination `json:"termination,omitempty"`
}

type Termination struct {
	Code   *uint32 `json:"code,omitempty"`
	Signal *uint32 `json:"signal,omitempty"`
}

type IPC struct {
	SocketType string `json:"socket_type"`
}

type Namespace struct {
	Inode uint32 `json:"inode"`
}

type Module struct {
	Name string `json:"name,omitempty"`
}

func ValidModuleName(name string) bool {
	if len(name) == 0 || len(name) > 46 {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

type Memory struct {
	Length              string  `json:"length"`
	RequestedProtection *uint32 `json:"requested_protection"`
}

func ValidMemoryProtection(protection uint32) bool {
	const rwx = 7
	const growDown = 0x01000000
	const growUp = 0x02000000
	return protection & ^uint32(rwx|growDown|growUp) == 0 && protection&(growDown|growUp) != (growDown|growUp)
}

type CredentialTransition struct {
	Before CredentialValues `json:"before"`
	Next   CredentialValues `json:"next"`
}

type CredentialDetails struct {
	SavedUID      *uint32 `json:"saved_uid"`
	SavedGID      *uint32 `json:"saved_gid"`
	FilesystemUID *uint32 `json:"filesystem_uid"`
	FilesystemGID *uint32 `json:"filesystem_gid"`
	Ambient       string  `json:"ambient_caps"`
	Inheritable   string  `json:"inheritable_caps"`
	Bounding      string  `json:"bounding_caps"`
}

func (d *CredentialDetails) valid(permitted uint64) bool {
	if d.SavedUID == nil || d.SavedGID == nil || d.FilesystemUID == nil || d.FilesystemGID == nil {
		return false
	}
	var masks [3]uint64
	for i, str := range []string{d.Ambient, d.Inheritable, d.Bounding} {
		n, err := strconv.ParseUint(str, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != str {
			return false
		}
		masks[i] = n
	}
	return masks[0] & ^(permitted&masks[1]) == 0
}

func (d *CredentialDetails) equal(other *CredentialDetails) bool {
	if d == nil || other == nil {
		return d == other
	}
	return *d.SavedUID == *other.SavedUID && *d.SavedGID == *other.SavedGID && *d.FilesystemUID == *other.FilesystemUID && *d.FilesystemGID == *other.FilesystemGID && d.Ambient == other.Ambient && d.Inheritable == other.Inheritable && d.Bounding == other.Bounding
}

type CredentialValues struct {
	Details       *CredentialDetails `json:"details,omitempty"`
	UID           *uint32            `json:"uid"`
	GID           *uint32            `json:"gid"`
	EffectiveUID  *uint32            `json:"effective_uid"`
	EffectiveGID  *uint32            `json:"effective_gid"`
	EffectiveCaps string             `json:"effective_caps"`
	PermittedCaps string             `json:"permitted_caps"`
}

func (v CredentialValues) valid() bool {
	if v.UID == nil || v.GID == nil || v.EffectiveUID == nil || v.EffectiveGID == nil {
		return false
	}
	effective, err := strconv.ParseUint(v.EffectiveCaps, 10, 64)
	if err != nil || strconv.FormatUint(effective, 10) != v.EffectiveCaps {
		return false
	}
	permitted, err := strconv.ParseUint(v.PermittedCaps, 10, 64)
	return err == nil && strconv.FormatUint(permitted, 10) == v.PermittedCaps && effective & ^permitted == 0 && (v.Details == nil || v.Details.valid(permitted))
}

// ConnectOutcome describes the Linux amd64 hook return only.
// Other negative results can include internal restart codes.
func ConnectOutcome(errno uint32) string {
	switch errno {
	case 115, 114:
		return "pending" // EINPROGRESS, EALREADY
	case 111, 110, 101, 113, 13, 1:
		return "failure" // refused, timeout, unreachable, denied
	default:
		return "observed"
	}
}

type Network struct {
	LinuxErrno  uint32 `json:"linux_errno,omitempty"`
	Family      string `json:"family"`
	PeerAddress string `json:"peer_address"`
	PeerPort    uint16 `json:"peer_port"`
	PeerScopeID uint32 `json:"peer_scope_id,omitempty"`
}

type File struct {
	Inode       string  `json:"inode"`
	DeviceMajor *uint32 `json:"device_major"`
	DeviceMinor *uint32 `json:"device_minor"`
	Access      string  `json:"access"`
}

type User struct {
	UID *uint32 `json:"uid"`
	GID *uint32 `json:"gid"`
}

type Extensions struct {
	Linux Linux `json:"linux"`
}

type Workload struct {
	Container string `json:"container_id"`
	Source    string `json:"source"`
	Revision  uint64 `json:"policy_revision"`
}

func ValidContainer(id string) bool { return lowerHex(id, 64) && id != strings.Repeat("0", 64) }

type Linux struct {
	Workload  *Workload `json:"workload,omitempty"`
	Version   string    `json:"version"`
	PIDScope  string    `json:"pid_scope"`
	UserScope string    `json:"user_scope,omitempty"`
	CgroupID  string    `json:"cgroup_id,omitempty"`
}

func NewUUID(random io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(random, b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func ValidUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' ||
		s[14] != '4' || !strings.ContainsRune("89ab", rune(s[19])) {
		return false
	}
	return lowerHex(strings.ReplaceAll(s, "-", ""), 32)
}

func lowerHex(s string, n int) bool {
	if len(s) != n || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func Text(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && utf8.ValidString(s) &&
		strings.IndexFunc(s, unicode.IsControl) == -1
}

func (e Event) Validate() error {
	minor, ok := strings.CutPrefix(e.SchemaVersion, "0.")
	v, err := strconv.ParseUint(minor, 10, 16)
	if !ok || err != nil || v < 1 || strconv.FormatUint(v, 10) != minor {
		return errors.New("unsupported schema version")
	}
	if !ValidUUID(e.EventID) || !ValidUUID(e.SessionID) ||
		(e.Host.EndpointID != "" && !ValidUUID(e.Host.EndpointID)) {
		return errors.New("invalid identifiers")
	}
	if !e.validClassification(v) || !Text(e.SensorVersion, 128) {
		return errors.New("invalid event classification or source")
	}
	t, err := time.Parse(time.RFC3339Nano, e.ObservedAt)
	if err != nil || t.Format(time.RFC3339Nano) != e.ObservedAt {
		return errors.New("invalid UTC receipt time")
	}
	ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
	if err != nil || strconv.FormatUint(ns, 10) != e.Time.MonotonicNS ||
		e.Time.Clock != "CLOCK_MONOTONIC" || e.Time.Quality != "monotonic_only" {
		return errors.New("invalid capture time")
	}
	if e.Evidence != nil && e.Evidence.Flow != nil {
		opened, _ := strconv.ParseUint(e.Evidence.Flow.OpenedNS, 10, 64)
		if opened > ns || e.Evidence.Flow.Next == 2 && opened != ns {
			return errors.New("invalid TCP flow timing")
		}
	}
	if e.Host.OS != "linux" || e.Host.Arch != "amd64" ||
		e.Extensions.Linux.Version != "1" || e.Extensions.Linux.PIDScope != "initial_pid_namespace" {
		return errors.New("unsupported platform profile")
	}
	credentialCommit := e.Type == "process.credential_commit"
	memoryProtect := e.Type == "memory.protect"
	ipc, namespace, module := e.Type == "ipc.socketpair", (e.Type == "namespace.uts_create" || e.Type == "namespace.net_create"), e.Type == "kernel.module_lifecycle"
	hasFile := e.Type == "file.open" || e.Type == "file.read" || e.Type == "file.write"
	hasNetwork := e.Type == "network.connect" || e.Type == "network.connect_result"
	if (e.Syscall != nil) != (e.Type == "system.syscall_result") {
		return errors.New("unexpected syscall fields")
	}
	scoped := e.hasObject() || e.Syscall != nil || hasFile || hasNetwork || credentialCommit || memoryProtect || ipc || e.Type == "ipc.pipe" || namespace || module
	if (e.IPC != nil) != ipc || (e.Namespace != nil) != namespace || (e.Module != nil) != module {
		return errors.New("incorrect activity payload")
	}
	if ipc && e.IPC.SocketType != "stream" && e.IPC.SocketType != "datagram" && e.IPC.SocketType != "seqpacket" {
		return errors.New("invalid IPC socket type")
	}
	if namespace && e.Namespace.Inode == 0 {
		return errors.New("invalid namespace inode")
	}
	if module {
		if e.Module.Name != "" && !ValidModuleName(e.Module.Name) {
			return errors.New("invalid module name")
		}
		if err := e.availability("module.name", e.Module.Name != ""); err != nil {
			return err
		}
	}
	if w := e.Extensions.Linux.Workload; w != nil && (!scoped || v < 18 || !ValidContainer(w.Container) || w.Source != "operator_signed_cgroup" || w.Revision == 0) {
		return errors.New("invalid workload attribution")
	}
	if scoped {
		cgroup, err := strconv.ParseUint(e.Extensions.Linux.CgroupID, 10, 64)
		if err != nil || cgroup == 0 || strconv.FormatUint(cgroup, 10) != e.Extensions.Linux.CgroupID {
			return errors.New("invalid cgroup scope")
		}
	} else if e.Extensions.Linux.CgroupID != "" {
		return errors.New("unexpected cgroup scope")
	}
	if (e.File != nil) != hasFile || (e.Network != nil) != hasNetwork {
		return errors.New("incorrect source-specific fields")
	}
	if (e.Memory != nil) != memoryProtect {
		return errors.New("incorrect memory fields")
	}
	if memory := e.Memory; memory != nil {
		size, err := strconv.ParseUint(memory.Length, 10, 64)
		if err != nil || size == 0 || strconv.FormatUint(size, 10) != memory.Length ||
			memory.RequestedProtection == nil || !ValidMemoryProtection(*memory.RequestedProtection) {
			return errors.New("invalid memory request")
		}
	}
	if (e.Credentials != nil) != credentialCommit {
		return errors.New("incorrect credential fields")
	}
	if credentials := e.Credentials; credentials != nil {
		before, next := credentials.Before, credentials.Next
		if !before.valid() || !next.valid() || (before.Details != nil) != (v >= 14) || (next.Details != nil) != (v >= 14) ||
			(*before.UID == *next.UID && *before.GID == *next.GID &&
				*before.EffectiveUID == *next.EffectiveUID && *before.EffectiveGID == *next.EffectiveGID &&
				before.EffectiveCaps == next.EffectiveCaps && before.PermittedCaps == next.PermittedCaps && before.Details.equal(next.Details)) {
			return errors.New("invalid credential transition")
		}
	}
	if file := e.File; file != nil {
		ino, err := strconv.ParseUint(file.Inode, 10, 64)
		if err != nil || ino == 0 || strconv.FormatUint(ino, 10) != file.Inode ||
			file.DeviceMajor == nil || file.DeviceMinor == nil || *file.DeviceMajor > 4095 || *file.DeviceMinor > 1048575 ||
			(file.Access != "read" && file.Access != "write" && file.Access != "read_write") ||
			e.Type != "file.open" && file.Access != e.Action {
			return errors.New("invalid file identity or access")
		}
	}
	if network := e.Network; network != nil {
		if network.LinuxErrno > 4095 || (network.LinuxErrno != 0) != (e.Type == "network.connect_result") {
			return errors.New("invalid network return")
		}
		addr, err := netip.ParseAddr(network.PeerAddress)
		if err != nil || addr.Zone() != "" || addr.String() != network.PeerAddress || network.PeerPort == 0 ||
			(network.Family != "ipv4" && network.Family != "ipv6") ||
			addr.Is4() != (network.Family == "ipv4") || addr.Is4() && network.PeerScopeID != 0 {
			return errors.New("invalid network peer")
		}
	}
	p := e.Process
	if p.PID == 0 || p.PID > math.MaxInt32 ||
		(p.PPID != nil && *p.PPID > math.MaxInt32) ||
		(p.Name != "" && !Text(p.Name, 15)) ||
		(p.ExecFilename != "" && !Text(p.ExecFilename, 191)) ||
		(p.EntityID != "" && (!lowerHex(p.EntityID, 64) || e.Host.EndpointID == "")) {
		return errors.New("invalid process fields")
	}
	termination := p.Termination
	if e.Type == "process.exit" && v >= 10 {
		if err := e.availability("process.termination", termination != nil); err != nil {
			return err
		}
		if termination != nil && ((termination.Code == nil) == (termination.Signal == nil) ||
			termination.Code != nil && *termination.Code > 255 ||
			termination.Signal != nil && (*termination.Signal == 0 || *termination.Signal > 64)) {
			return errors.New("invalid process termination")
		}
	} else if termination != nil || e.FieldStatus["process.termination"] != "" {
		return errors.New("unexpected process termination")
	}
	hasUser := e.User != nil
	if hasUser && (e.User.UID == nil || e.User.GID == nil || e.Extensions.Linux.UserScope != "initial_user_namespace_real") ||
		!hasUser && e.Extensions.Linux.UserScope != "" {
		return errors.New("invalid credential scope or values")
	}
	for path, present := range map[string]bool{
		"process.ppid": p.PPID != nil, "process.name": p.Name != "", "process.exec_filename": p.ExecFilename != "",
		"user.uid": hasUser, "user.gid": hasUser,
	} {
		if err := e.availability(path, present); err != nil {
			return err
		}
	}
	if v >= 2 {
		if err := e.availability("process.entity_id", p.EntityID != ""); err != nil {
			return err
		}
	}
	if p.ParentEntityID != "" && (v < 4 || (e.Type != "process.exec" && e.Type != "process.create" && e.Type != "process.parent_snapshot") || e.Host.EndpointID == "" ||
		p.PPID == nil || *p.PPID == 0 || !lowerHex(p.ParentEntityID, 64)) {
		return errors.New("invalid stable parent identity")
	}
	if v >= 4 && (e.Type == "process.exec" || e.Type == "process.create" || e.Type == "process.parent_snapshot") {
		if err := e.availability("process.parent_entity_id", p.ParentEntityID != ""); err != nil {
			return err
		}
	}
	if len(e.FieldStatus) > 64 {
		return errors.New("field status limit exceeded")
	}
	for path, status := range e.FieldStatus {
		if !validKey(path) || statusConflicts(path, e) {
			return errors.New("invalid field status path")
		}
		switch status {
		case "unsupported", "unavailable", "unknown", "redacted":
		default:
			return errors.New("invalid field status")
		}
	}
	return nil
}

func (e Event) validClassification(minor uint64) bool {
	if e.hasObject() {
		return e.validObject(minor)
	}
	if e.Type == "system.syscall_result" {
		return e.validSyscall(minor)
	}
	if e.Type == "file.open" {
		return minor >= 5 && e.Category == "file" && e.Action == "open" &&
			e.Outcome == "success" && e.Source == FileSource
	}
	if e.Type == "file.read" || e.Type == "file.write" {
		return minor >= 11 && e.Category == "file" && e.Outcome == "success" &&
			((e.Type == "file.read" && e.Action == "read" && e.Source == FileReadSource) ||
				(e.Type == "file.write" && e.Action == "write" && e.Source == FileWriteSource))
	}
	if e.Type == "network.connect_result" {
		return minor >= 15 && e.Category == "network" && e.Action == "connect" && e.Network != nil && e.Outcome == ConnectOutcome(e.Network.LinuxErrno) && e.Source == NetworkSource
	}
	if e.Type == "network.connect" {
		return minor >= 6 && e.Category == "network" && e.Action == "connect" &&
			e.Outcome == "success" && e.Source == NetworkSource
	}
	if e.Type == "memory.protect" {
		return minor >= 8 && e.Category == "memory" && e.Action == "protect" &&
			e.Outcome == "success" && e.Source == MemorySource
	}
	switch e.Type {
	case "ipc.pipe":
		return minor >= 13 && e.Category == "ipc" && e.Action == "create" && e.Outcome == "success" && e.Source == PipeSource
	case "ipc.socketpair":
		return minor >= 9 && e.Category == "ipc" && e.Action == "create" && e.Outcome == "success" && e.Source == IPCSource
	case "namespace.net_create":
		return minor >= 12 && e.Category == "namespace" && e.Action == "create" && e.Outcome == "success" && e.Source == NamespaceSource
	case "namespace.uts_create":
		return minor >= 9 && e.Category == "namespace" && e.Action == "create" && e.Outcome == "success" && e.Source == NamespaceSource
	case "kernel.module_lifecycle":
		return minor >= 9 && e.Category == "kernel" && e.Outcome == "observed" &&
			((e.Source == ModuleFormedSource && e.Action == "formed") || (e.Source == ModuleTeardownSource && e.Action == "teardown"))
	}
	if e.Category != "process" {
		return false
	}
	switch e.Type {
	case "process.exec":
		return e.Action == "exec" && e.Outcome == "success" && e.Source == ExecSource
	case "process.credential_commit":
		return minor >= 7 && e.Action == "commit_credentials" && e.Outcome == "observed" && e.Source == CredentialSource
	case "process.create":
		return minor >= 3 && e.Action == "create" && e.Outcome == "success" && e.Source == CreationSource
	case "process.exit":
		return minor >= 3 && e.Action == "exit" && e.Outcome == "observed" && e.Source == TerminationSource
	default:
		return false
	}
}

func statusConflicts(path string, e Event) bool {
	switch path {
	case "schema_version", "event_id", "session_id", "category", "type", "action", "outcome",
		"source", "sensor_version", "observed_at", "time", "time.monotonic_ns", "time.clock",
		"time.quality", "host", "host.os", "host.arch", "process", "process.pid",
		"extensions", "extensions.linux", "extensions.linux.version", "extensions.linux.pid_scope", "field_status":
		return true
	case "host.endpoint_id":
		return e.Host.EndpointID != ""
	case "extensions.linux.user_scope", "user":
		return e.User != nil
	default:
		return false
	}
}

func (e Event) availability(path string, present bool) error {
	_, hasStatus := e.FieldStatus[path]
	if present == hasStatus {
		return fmt.Errorf("expected a value or a status for %s", path)
	}
	return nil
}

func (e Event) Line() ([]byte, error) {
	if e.SchemaVersion != Version && e.SchemaVersion != LifecycleVersion && e.SchemaVersion != AncestryVersion && e.SchemaVersion != FileVersion && e.SchemaVersion != NetworkVersion && e.SchemaVersion != CredentialVersion && e.SchemaVersion != MemoryVersion && e.SchemaVersion != ActivityVersion && e.SchemaVersion != ExitStatusVersion && e.SchemaVersion != FileIOVersion && e.SchemaVersion != NetNSVersion && e.SchemaVersion != PipeVersion && e.SchemaVersion != ExtendedCredentialVersion && e.SchemaVersion != NetworkResultVersion && e.SchemaVersion != SyscallVersion && e.SchemaVersion != ObjectVersion && e.SchemaVersion != EvidenceVersion && e.SchemaVersion != ExtendedActivityVersion {
		return nil, errors.New("cannot emit another schema version")
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	line, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(line) >= MaxLine {
		return nil, errors.New("event exceeds line limit")
	}
	return append(line, '\n'), nil
}
