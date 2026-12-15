//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
)

const lifecycleSHA256 = "902f89ba975318770a476ba1d10f111899a0a8857c98bdd5532a8f3dafbc22de"

// attachLifecycle shares the existing ring and counters, so both profiles use
// one delivery order and the same loss and shutdown accounting.
func attachLifecycle(types *btf.Spec, obj *execObjects, ring uint32) (func() error, error) {
	if err := lifecycleTypes(types); err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(_LifeBytes)) != lifecycleSHA256 {
		return nil, &StageError{"lifecycle_integrity", errors.New("embedded lifecycle object digest mismatch")}
	}
	spec, err := loadLife()
	if err != nil {
		return nil, &StageError{"lifecycle_object", err}
	}
	spec.Maps[lifeMapEvents].MaxEntries = ring
	var programs lifePrograms
	if err = spec.LoadAndAssign(&programs, &ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{KernelTypes: types},
		MapReplacements: map[string]*ebpf.Map{
			lifeMapEvents:   obj.Events,
			lifeMapCounters: obj.Counters,
		},
	}); err != nil {
		return nil, &StageError{"lifecycle_load", err}
	}
	closePrograms := func() error {
		return errors.Join(programs.ObserveCreation.Close(), programs.ObserveTermination.Close())
	}
	forks, err := link.AttachRawTracepoint(link.RawTracepointOptions{
		Name: "sched_process_fork", Program: programs.ObserveCreation,
	})
	if err != nil {
		return nil, cleanup(&StageError{"creation_attach", err}, "lifecycle_close", closePrograms())
	}
	exits, err := link.AttachTracing(link.TracingOptions{Program: programs.ObserveTermination})
	if err != nil {
		return nil, cleanup(&StageError{"termination_attach", err}, "lifecycle_close", errors.Join(forks.Close(), closePrograms()))
	}
	return func() error { return errors.Join(exits.Close(), forks.Close(), closePrograms()) }, nil
}

func lifecycleTypes(types *btf.Spec) error {
	var fork *btf.Typedef
	if err := types.TypeByName("btf_trace_sched_process_fork", &fork); err != nil {
		return &StageError{"lifecycle_btf", err}
	}
	ptr, ok := btf.UnderlyingType(fork).(*btf.Pointer)
	if !ok {
		return &StageError{"lifecycle_btf", errors.New("incompatible fork tracepoint prototype")}
	}
	forkProto, ok := ptr.Target.(*btf.FuncProto)
	if !ok || len(forkProto.Params) != 3 ||
		!taskPointer(forkProto.Params[1].Type) || !taskPointer(forkProto.Params[2].Type) {
		return &StageError{"lifecycle_btf", errors.New("incompatible fork tracepoint arguments")}
	}
	var exit *btf.Func
	if err := types.TypeByName("taskstats_exit", &exit); err != nil {
		return &StageError{"lifecycle_btf", err}
	}
	proto, ok := exit.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 2 || !taskPointer(proto.Params[0].Type) || proto.Params[1].Name != "group_dead" {
		return &StageError{"lifecycle_btf", errors.New("group-death argument unavailable")}
	}
	if typ, ok := btf.UnderlyingType(proto.Params[1].Type).(*btf.Int); !ok || typ.Size != 4 {
		return &StageError{"lifecycle_btf", errors.New("incompatible group-death argument")}
	}
	return nil
}

func taskPointer(t btf.Type) bool {
	ptr, ok := btf.UnderlyingType(t).(*btf.Pointer)
	if !ok {
		return false
	}
	task, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
	return ok && task.Name == "task_struct"
}
