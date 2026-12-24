package events

import "math"

const EvidenceVersion = "0.18"
const ExtendedActivityVersion = "0.19"
const TCPFlowType = "network.tcp_flow"

const maxGroupPrefix = 4

type Evidence struct {
	Observation    string        `json:"observation,omitempty"`
	File           *FileActivity `json:"file,omitempty"`
	BPFCommand     *uint32       `json:"linux_bpf_command,omitempty"`
	SharedMemoryID *uint32       `json:"linux_shmid,omitempty"`
	Remote         *RemoteAccess `json:"remote_request,omitempty"`
	Groups         *GroupRequest `json:"target_groups,omitempty"`
	TCP            *TCPTransfer  `json:"tcp,omitempty"`
	Flow           *TCPFlow      `json:"tcp_flow,omitempty"`
}
type RemoteAccess struct {
	TargetPID uint32 `json:"target_pid"`
	Requested uint32 `json:"requested_bytes"`
}
type GroupRequest struct {
	Count     *uint32  `json:"count"`
	IDs       []uint32 `json:"initial_namespace_gid_prefix"`
	Truncated bool     `json:"truncated"`
}
type TCPTransfer struct {
	Family string `json:"family"`
	Bytes  uint32 `json:"result_bytes"`
	Local  uint16 `json:"local_port,omitempty"`
	Peer   uint16 `json:"connected_peer_port,omitempty"`
	Cookie string `json:"linux_socket_cookie,omitempty"`
}

// TCPFlow identifies one active-open epoch of a Linux socket. The process
// and cgroup on the event belong to the opener, even for later transitions.
type TCPFlow struct {
	Cookie   string `json:"linux_socket_cookie"`
	OpenedNS string `json:"opened_monotonic_ns"`
	Previous uint32 `json:"previous_linux_tcp_state"`
	Next     uint32 `json:"next_linux_tcp_state"`
}

func EvidenceTypes() []string {
	var types []string
	for _, h := range objectHooks[26:36] {
		if len(types) == 0 || types[len(types)-1] != h.Type {
			types = append(types, h.Type)
		}
	}
	return types
}

func (e Event) validEvidence() bool {
	x := e.Evidence
	if x == nil {
		return false
	}
	count := 0
	for _, present := range []bool{x.Observation != "", x.File != nil, x.BPFCommand != nil, x.SharedMemoryID != nil, x.Remote != nil, x.Groups != nil, x.TCP != nil, x.Flow != nil} {
		if present {
			count++
		}
	}
	if count != 1 {
		return false
	}
	switch e.Type {
	case "ipc.system_bus_request":
		return x.Observation == "system_bus_path_match"
	case "process.parent_snapshot":
		return x.Observation == "leader_exit_entry" && e.Process.PPID != nil && *e.Process.PPID != e.Process.PID && e.Process.ParentEntityID != "" && e.Process.ParentEntityID != e.Process.EntityID
	case "file.close_request", "ipc.fifo_open":
		f := x.File
		return f != nil && positiveDecimal(f.Inode) && f.Major != nil && *f.Major <= 4095 && f.Minor != nil && *f.Minor <= 1048575 && f.RequestedMask == nil && f.Bytes == nil
	case "kernel.bpf_check":
		return x.BPFCommand != nil
	case "ipc.shared_memory_check":
		return x.SharedMemoryID != nil && *x.SharedMemoryID <= math.MaxInt32
	case "memory.remote_request":
		r := x.Remote
		return r != nil && r.TargetPID > 0 && r.TargetPID <= math.MaxInt32 && r.TargetPID != e.Process.PID && r.Requested > 0 && r.Requested <= math.MaxInt32
	case "process.group_request":
		g := x.Groups
		return g != nil && g.Count != nil && *g.Count <= 65536 && g.IDs != nil && len(g.IDs) == int(min(*g.Count, maxGroupPrefix)) && g.Truncated == (*g.Count > maxGroupPrefix)
	case TCPFlowType:
		f := x.Flow
		return f != nil && positiveDecimal(f.Cookie) && positiveDecimal(f.OpenedNS) &&
			f.Previous > 0 && f.Previous <= 12 && f.Next > 0 && f.Next <= 12 &&
			f.Previous != f.Next && (f.Next != 2 || f.Previous == 7)
	case "network.tcp_transfer":
		t := x.TCP
		return t != nil && (t.Family == "ipv4" || t.Family == "ipv6") && t.Bytes > 0 && t.Bytes <= math.MaxInt32 && (t.Cookie == "" || positiveDecimal(t.Cookie))
	}
	return false
}
