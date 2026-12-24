package events

import (
	"math"
	"strconv"
	"strings"
)

const ObjectVersion = "0.17"

type FileActivity struct {
	Inode         string  `json:"inode"`
	Major         *uint32 `json:"device_major"`
	Minor         *uint32 `json:"device_minor"`
	RequestedMask *uint32 `json:"linux_attribute_mask,omitempty"`
	Bytes         *uint32 `json:"bytes,omitempty"`
}

type SocketActivity struct {
	Family        string  `json:"family"`
	Protocol      string  `json:"protocol"`
	LocalPort     uint16  `json:"local_port,omitempty"`
	ConnectedPort uint16  `json:"connected_peer_port,omitempty"`
	ResultBytes   *uint32 `json:"result_bytes,omitempty"`
}

type CredentialActivity struct {
	PreviousEUID   *uint32 `json:"previous_euid"`
	TargetEUID     *uint32 `json:"target_euid"`
	PreviousGroups *uint32 `json:"previous_group_count"`
	TargetGroups   *uint32 `json:"target_group_count"`
}

type Mapping struct {
	Length  string  `json:"length"`
	RWX     *uint32 `json:"requested_rwx"`
	Backing string  `json:"requested_backing"`
}

type NamespaceSet struct {
	Mount           uint32 `json:"mount"`
	IPC             uint32 `json:"ipc"`
	Network         uint32 `json:"network"`
	UTS             uint32 `json:"uts"`
	Cgroup          uint32 `json:"cgroup,omitempty"`
	PIDForChildren  uint32 `json:"pid_for_children,omitempty"`
	Time            uint32 `json:"time,omitempty"`
	TimeForChildren uint32 `json:"time_for_children,omitempty"`
}

// ObjectHook maps a stable ABI tag to a single event classification.
type ObjectHook struct{ Type, Action, Function, Phase string }

var objectHooks = [...]ObjectHook{
	{},
	{"file.operation", "rename", "vfs_rename", "fentry"},
	{"file.operation", "unlink", "vfs_unlink", "fentry"},
	{"file.operation", "link", "vfs_link", "fentry"},
	{"file.operation", "attributes", "notify_change", "fentry"},
	{"file.operation", "readv", "vfs_readv", "fexit"},
	{"file.operation", "writev", "vfs_writev", "fexit"},
	{"file.operation", "iter_read", "vfs_iter_read", "fexit"},
	{"file.operation", "iter_write", "vfs_iter_write", "fexit"},
	{"network.socket", "bind", "inet_bind", "fexit"},
	{"network.socket", "bind", "inet6_bind", "fexit"},
	{"network.socket", "listen", "inet_listen", "fexit"},
	{"network.socket", "accept", "inet_accept", "fexit"},
	{"network.socket", "shutdown", "inet_shutdown", "fexit"},
	{"network.socket", "send", "udp_sendmsg", "fexit"},
	{"network.socket", "receive", "sock_recvmsg", "fexit"},
	{"network.socket", "close", "tcp_close", "fentry"},
	{"network.socket", "connect", "inet_stream_connect", "fexit"},
	{"ipc.unix_socket", "bind", "unix_bind", "fexit"},
	{"ipc.unix_socket", "connect", "unix_stream_connect", "fexit"},
	{"ipc.unix_socket", "datagram_connect", "unix_dgram_connect", "fexit"},
	{"process.credential_context", "override", "override_creds", "fentry"},
	{"process.credential_context", "restore", "revert_creds", "fentry"},
	{"process.credential_context", "commit", "commit_creds", "fentry"},
	{"memory.mapping", "map", "vm_mmap_pgoff", "fexit"},
	{"namespace.switch", "switch", "switch_task_namespaces", "fentry"},
	{"file.close_request", "close", "filp_flush", "fentry"},
	{"ipc.fifo_open", "open", "fifo_open", "fentry"},
	{"kernel.bpf_check", "check", "security_bpf", "fentry"},
	{"ipc.shared_memory_check", "attach", "security_shm_shmat", "fentry"},
	{"memory.remote_request", "access", "access_process_vm", "fentry"},
	{"process.group_request", "set", "set_groups", "fentry"},
	{"network.tcp_transfer", "send", "tcp_sendmsg", "fexit"},
	{"network.tcp_transfer", "receive", "tcp_recvmsg", "fexit"},
	{"ipc.system_bus_request", "connect", "unix_stream_connect", "fentry"},
	{"process.parent_snapshot", "sample", "do_exit", "fentry"},
	{"network.socket", "send", "udpv6_sendmsg", "fexit"},
	{TCPFlowType, "state_change", "tcp_set_state", "fentry"},
}

func LookupObjectHook(tag uint32) (ObjectHook, bool) {
	if tag == 0 || tag >= uint32(len(objectHooks)) {
		return ObjectHook{}, false
	}
	return objectHooks[tag], true
}
func (h ObjectHook) Source() string { return "linux." + h.Phase + "." + h.Function }
func (h ObjectHook) Outcome() string {
	if h.Phase == "fentry" {
		return "observed"
	}
	return "success"
}

func positiveDecimal(s string) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}
func (e Event) hasObject() bool {
	return e.Evidence != nil || e.FileActivity != nil || e.SocketActivity != nil || e.CredentialActivity != nil || e.Mapping != nil || e.NamespaceSet != nil
}

func (e Event) validObject(minor uint64) bool {
	if minor < 17 || e.User != nil || e.Process.Name != "" || e.Process.ExecFilename != "" || e.Process.PPID != nil && e.Type != "process.parent_snapshot" {
		return false
	}
	if (e.FileActivity != nil) != (e.Type == "file.operation") ||
		(e.SocketActivity != nil) != (e.Type == "network.socket" || e.Type == "ipc.unix_socket") ||
		(e.CredentialActivity != nil) != (e.Type == "process.credential_context") ||
		(e.Mapping != nil) != (e.Type == "memory.mapping") ||
		(e.NamespaceSet != nil) != (e.Type == "namespace.switch") {
		return false
	}
	for i, h := range objectHooks[1:] {
		legacyUDP := h.Function == "udp_sendmsg" && e.Source == "linux.fexit.sock_sendmsg"
		legacyClose := h.Function == "filp_flush" && e.Source == "linux.fentry.filp_close"
		if e.Type != h.Type || e.Action != h.Action || (!legacyUDP && !legacyClose && e.Source != h.Source()) || e.Outcome != h.Outcome() {
			continue
		}
		if h.Type == TCPFlowType {
			return minor >= 19 && e.Category == "network" && e.validEvidence()
		}
		if i+1 >= 26 && i+1 <= 35 {
			return minor >= 18 && strings.HasPrefix(e.Type, e.Category+".") && e.validEvidence()
		}
		if e.Evidence != nil {
			return false
		}
		switch e.Type {
		case "file.operation":
			f := e.FileActivity
			return e.Category == "file" && positiveDecimal(f.Inode) && f.Major != nil && *f.Major <= 4095 && f.Minor != nil && *f.Minor <= 1048575 &&
				(f.RequestedMask != nil) == (e.Action == "attributes") && (f.Bytes != nil) == (h.Phase == "fexit") && (f.Bytes == nil || *f.Bytes > 0)
		case "network.socket":
			s := e.SocketActivity
			udpIO := e.Action == "send" || e.Action == "receive"
			if e.Category != "network" || (s.Family != "ipv4" && s.Family != "ipv6") || (s.Protocol != "tcp" && s.Protocol != "udp") ||
				(s.ResultBytes != nil) != udpIO || (udpIO && (s.Protocol != "udp" || *s.ResultBytes > math.MaxInt32)) {
				return false
			}
			if h.Function == "inet6_bind" && s.Family != "ipv6" || h.Function == "inet_bind" && s.Family != "ipv4" {
				return false
			}
			return udpIO || e.Action == "bind" || e.Action == "shutdown" || s.Protocol == "tcp"
		case "ipc.unix_socket":
			s := e.SocketActivity
			return e.Category == "ipc" && s.Family == "unix" && s.LocalPort == 0 && s.ConnectedPort == 0 && s.ResultBytes == nil &&
				(s.Protocol == "stream" || s.Protocol == "datagram" || s.Protocol == "seqpacket") &&
				(e.Action == "bind" || (e.Action == "datagram_connect") == (s.Protocol == "datagram"))
		case "process.credential_context":
			c := e.CredentialActivity
			return e.Category == "process" && c.PreviousEUID != nil && c.TargetEUID != nil && c.PreviousGroups != nil && *c.PreviousGroups <= 65536 && c.TargetGroups != nil && *c.TargetGroups <= 65536
		case "memory.mapping":
			m := e.Mapping
			return e.Category == "memory" && positiveDecimal(m.Length) && m.RWX != nil && *m.RWX <= 7 && (m.Backing == "anonymous" || m.Backing == "other")
		case "namespace.switch":
			n := e.NamespaceSet
			return e.Category == "namespace" && n.Mount != 0 && n.Network != 0 && n.IPC != 0 && n.UTS != 0 &&
				(minor >= 19 || n.Cgroup|n.PIDForChildren|n.Time|n.TimeForChildren == 0)
		}
	}
	return false
}
