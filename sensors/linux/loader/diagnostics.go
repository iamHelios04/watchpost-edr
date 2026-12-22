//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"fmt"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

type Diagnostics struct {
	Platform            string          `json:"platform"`
	KernelRelease       string          `json:"kernel_release,omitempty"`
	EmbeddedObjects     map[string]bool `json:"embedded_objects"`
	TracepointMetadata  string          `json:"tracepoint_metadata"`
	KernelBTF           string          `json:"kernel_btf"`
	RuntimeVerification string          `json:"runtime_verification"`
}

func Inspect() Diagnostics {
	result := Diagnostics{
		Platform: "linux/amd64", TracepointMetadata: "readable", KernelBTF: "readable",
		RuntimeVerification: "not_run", EmbeddedObjects: make(map[string]bool),
	}
	var machine unix.Utsname
	if unix.Uname(&machine) == nil {
		result.KernelRelease = unix.ByteSliceToString(machine.Release[:])
	}
	for _, item := range []struct {
		name   string
		object []byte
		digest string
	}{
		{"objects", _ObjectsBytes, objectsSHA256}, {"syscalls", _SyscallsBytes, syscallSHA256}, {"exec", _ExecBytes, ObjectSHA256}, {"lifecycle", _LifeBytes, lifecycleSHA256},
		{"files", _FilesBytes, fileObjectSHA256}, {"network", _NetworkBytes, networkObjectSHA256},
		{"credentials", _CredentialsBytes, credentialObjectSHA256}, {"memory", _MemoryBytes, memoryObjectSHA256},
		{"activity", _ActivityBytes, activitySHA256},
	} {
		result.EmbeddedObjects[item.name] = fmt.Sprintf("%x", sha256.Sum256(item.object)) == item.digest
	}
	if err := preflight(false); err != nil {
		_, result.TracepointMetadata = Failure(err)
		if result.TracepointMetadata == "error" {
			result.TracepointMetadata = "unavailable"
		}
	}
	if _, err := btf.LoadSpec("/sys/kernel/btf/vmlinux"); err != nil {
		_, result.KernelBTF = Failure(err)
		if result.KernelBTF == "error" {
			result.KernelBTF = "unavailable"
		}
	}
	return result
}
