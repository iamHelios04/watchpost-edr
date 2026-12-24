//go:build linux

package supervisor

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"helios.local/edr/schema/events"
)

// DurableProfile is configured by the local service owner. Lifecycle observes
// process events host-wide. All non-process activity requires an exact scope.
type DurableProfile struct {
	ContainerID, ContainerBoot, ContainerScope     string
	PolicyRevision                                 uint64
	Seal                                           bool
	FairQueue                                      bool
	Evidence, Mutations, Sockets, Context, TCPFlow bool
	Ancestry                                       bool
	Syscalls                                       bool
	Lifecycle                                      bool
	MeasureLatency                                 bool
	ModuleLifecycle, NamespaceCreation             bool
	MixedCgroup                                    string
}

type captureScope struct {
	workload *events.Workload
	ancestry bool
	args     []string
	types    []string
	cgroupID string
	measure  bool
}

func (p DurableProfile) resolve() (captureScope, error) {
	if p.Ancestry && !p.Lifecycle {
		return captureScope{}, errors.New("ancestry requires lifecycle")
	}
	if (p.Evidence || p.Mutations || p.Sockets || p.Context || p.Syscalls || p.TCPFlow || p.ModuleLifecycle || p.NamespaceCreation) && p.MixedCgroup == "" {
		return captureScope{}, errors.New("scoped activity requires a mixed cgroup")
	}
	var id string
	if p.MixedCgroup != "" {
		suffix, ok := strings.CutPrefix(p.MixedCgroup, "helios-lab-")
		if !ok || !events.ValidUUID(suffix) {
			return captureScope{}, errors.New("expected dedicated lab cgroup")
		}
		file, err := os.Open("/sys/fs/cgroup/" + p.MixedCgroup)
		if err != nil {
			return captureScope{}, err
		}
		info, err := file.Stat()
		var fs unix.Statfs_t
		if err = errors.Join(err, unix.Fstatfs(int(file.Fd()), &fs), file.Close()); err != nil {
			return captureScope{}, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || !info.IsDir() || st.Ino == 0 || fs.Type != unix.CGROUP2_SUPER_MAGIC {
			return captureScope{}, errors.New("invalid durable cgroup")
		}
		id = strconv.FormatUint(st.Ino, 10)
	}
	if p.ContainerID != "" || p.ContainerBoot != "" || p.ContainerScope != "" {
		boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil || !events.ValidContainer(p.ContainerID) || !events.ValidUUID(p.ContainerBoot) || strings.TrimSpace(string(boot)) != p.ContainerBoot || id == "" || id != p.ContainerScope || p.PolicyRevision == 0 {
			return captureScope{}, errors.New("container authorization mismatch")
		}
	}
	return p.scope(id), nil
}

func (p DurableProfile) scope(id string) captureScope {
	s := captureScope{ancestry: p.Ancestry, types: []string{"process.exec"}, cgroupID: id}
	if p.ContainerID != "" {
		s.workload = &events.Workload{Container: p.ContainerID, Source: "operator_signed_cgroup", Revision: p.PolicyRevision}
	}
	if p.Seal {
		s.args = append(s.args, "-seal-collector")
	}
	if p.FairQueue {
		s.args = append(s.args, "-queue-depth", "64", "-fair-queue")
	}
	if p.MeasureLatency {
		s.measure = true
		s.args = append(s.args, "-measure-latency")
	}
	if id != "" {
		if p.Mutations {
			s.args = append(s.args, "-mutation-cgroup", p.MixedCgroup)
			s.types = append(s.types, "file.operation")
		}
		if p.Sockets {
			s.args = append(s.args, "-socket-cgroup", p.MixedCgroup)
			s.types = append(s.types, "network.socket", "ipc.unix_socket")
		}
		if p.Context {
			s.args = append(s.args, "-context-cgroup", p.MixedCgroup)
			s.types = append(s.types, "process.credential_context", "memory.mapping", "namespace.switch")
		}
	}
	if p.Evidence && id != "" {
		s.args = append(s.args, "-evidence-cgroup", p.MixedCgroup)
		s.types = append(s.types, events.EvidenceTypes()...)
	}
	if p.TCPFlow && id != "" {
		s.args = append(s.args, "-tcp-flow-cgroup", p.MixedCgroup)
		s.types = append(s.types, events.TCPFlowType)
	}
	if p.Syscalls && id != "" {
		s.args = append(s.args, "-syscall-cgroup", p.MixedCgroup)
		s.types = append(s.types, "system.syscall_result")
	}
	if p.Ancestry {
		s.args = append(s.args, "-process-ancestry")
	}
	if p.Lifecycle {
		s.args = append(s.args, "-process-lifecycle")
		s.types = append(s.types, "process.create", "process.exit")
	}
	if id != "" {
		name := p.MixedCgroup
		s.args = append(s.args, "-file-cgroup", name, "-file-io", "-network-cgroup", name, "-network-results", "-credential-cgroup", name, "-memory-cgroup", name, "-ipc-cgroup", name, "-pipe-cgroup", name)
		s.types = append(s.types, "file.open", "file.read", "file.write", "network.connect", "network.connect_result", "process.credential_commit", "memory.protect", "ipc.socketpair")
		if p.NamespaceCreation {
			s.args = append(s.args, "-namespace-cgroup", name, "-netns-cgroup", name)
			s.types = append(s.types, "namespace.uts_create")
		}
		if p.ModuleLifecycle {
			s.args = append(s.args, "-module-cgroup", name)
			s.types = append(s.types, "kernel.module_lifecycle")
		}
		if p.NamespaceCreation {
			s.types = append(s.types, "namespace.net_create")
		}
		s.types = append(s.types, "ipc.pipe")
	}
	return s
}

func (s captureScope) allows(e events.Event) bool {
	if e.Extensions.Linux.Workload != nil {
		return false
	}
	if e.Type == "process.exec" {
		if e.User != nil || e.Process.Name != "" || e.Process.ExecFilename != "" {
			return false
		}
		if s.ancestry {
			return e.SchemaVersion == events.AncestryVersion
		}
		return e.Process.EntityID == "" && e.Process.ParentEntityID == "" && e.Process.PPID == nil
	}
	if !slices.Contains(s.types, e.Type) {
		return false
	}
	if e.Type == "process.create" || e.Type == "process.exit" {
		return true
	}
	return s.cgroupID != "" && e.Extensions.Linux.CgroupID == s.cgroupID
}

// CheckBinding detects removal or substitution of a signed workload cgroup.
func (p DurableProfile) CheckBinding() error {
	if p.ContainerID == "" {
		return nil
	}
	_, err := p.resolve()
	return err
}
