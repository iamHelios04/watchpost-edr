package events

import "slices"

const SyscallVersion = "0.16"

// The positive return value can contain an address or a descriptor. Keep
// only the operation and the magnitude of a negative kernel return.
type SyscallResult struct {
	Name           string `json:"name"`
	NegativeReturn uint32 `json:"negative_return,omitempty"`
}

var syscallNames = []string{
	"rename", "renameat", "renameat2", "unlink", "unlinkat", "chmod", "fchmod", "fchmodat", "chown", "fchown", "truncate", "ftruncate", "readv", "writev",
	"bind", "listen", "accept", "accept4", "sendto", "recvfrom", "shutdown",
	"setgroups", "setfsuid", "setfsgid", "capset",
	"mmap", "munmap", "mremap", "process_vm_readv", "process_vm_writev",
	"bpf", "perf_event_open", "init_module", "finit_module", "delete_module",
	"shmget", "shmat", "shmdt", "msgget", "msgsnd", "msgrcv", "kill", "tgkill", "mknod", "mknodat",
	"setns", "unshare", "clone", "clone3",
}

func SyscallNames() []string { return slices.Clone(syscallNames) }

func (s SyscallResult) Outcome() string {
	// Some calls return previous IDs. Internal restart codes are not final errno values.
	if s.Name == "setfsuid" || s.Name == "setfsgid" || s.NegativeReturn >= 512 {
		return "observed"
	}
	if s.NegativeReturn != 0 {
		return "failure"
	}
	return "success"
}

func (e Event) validSyscall(minor uint64) bool {
	return minor >= 16 && e.Syscall != nil && e.Syscall.NegativeReturn <= 4095 && slices.Contains(syscallNames, e.Syscall.Name) &&
		e.Category == "system" && e.Action == e.Syscall.Name && e.Source == "linux.syscalls.sys_exit_"+e.Syscall.Name && e.Outcome == e.Syscall.Outcome()
}
