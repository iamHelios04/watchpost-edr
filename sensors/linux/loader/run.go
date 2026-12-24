//go:build linux && amd64

package loader

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
	"helios.local/edr/internal/collector"
	"helios.local/edr/schema/events"
)

const ObjectSHA256 = "9cdecdbaa3412b8c92e63111a349e4a7b0380ebfa98148644e883677803e407c"
const DefaultRing = 256 * 1024

type Config struct {
	FairQueue                                                   bool
	EvidenceCgroup, MutationCgroup, SocketCgroup, ContextCgroup string
	TCPFlowCgroup                                               string
	Ancestry                                                    bool
	SyscallCgroup                                               string
	EndpointID                                                  string
	Details                                                     bool
	RingBytes                                                   uint32
	MeasureLatency                                              bool
	Lifecycle                                                   bool
	FileCgroup                                                  string
	FileIO                                                      bool
	NetworkCgroup                                               string
	NetworkResults                                              bool
	CredentialCgroup                                            string
	MemoryCgroup                                                string
	IPCCgroup, NamespaceCgroup, ModuleCgroup                    string
	NetNSCgroup, PipeCgroup                                     string
	QueueDepth                                                  int
	HealthInterval                                              time.Duration
}

type Health = collector.Health
type Counts = collector.Counts
type KernelCounts = collector.KernelCounts

func (cfg Config) Run(ctx context.Context, output collector.Output, health collector.Reporter) (err error) {
	if !events.ValidUUID(cfg.EndpointID) || cfg.RingBytes < uint32(os.Getpagesize()) ||
		cfg.RingBytes > DefaultRing || cfg.RingBytes&(cfg.RingBytes-1) != 0 {
		return &StageError{"configuration", errors.New("invalid endpoint UUID or ring capacity")}
	}
	if cfg.Ancestry && (!cfg.Lifecycle || cfg.Details) {
		return &StageError{"configuration", errors.New("ancestry requires lifecycle and excludes detailed exec")}
	}
	if cfg.NetworkResults && cfg.NetworkCgroup == "" {
		return &StageError{"configuration", errors.New("network results require an explicit cgroup")}
	}
	if cfg.FileIO && cfg.FileCgroup == "" {
		return &StageError{"configuration", errors.New("file I/O requires an explicit cgroup")}
	}
	if cfg.FairQueue && cfg.QueueDepth < 2 || cfg.QueueDepth < 0 || cfg.QueueDepth > collector.MaxQueue ||
		(cfg.HealthInterval != 0 && (cfg.HealthInterval < time.Second || cfg.HealthInterval > 30*time.Second)) {
		return &StageError{"configuration", errors.New("invalid queue or health interval")}
	}
	var queue *collector.Queue
	if cfg.QueueDepth != 0 {
		newQueue := collector.NewQueue
		if cfg.FairQueue {
			newQueue = collector.NewFairQueue
		}
		queue, err = newQueue(cfg.QueueDepth)
		if err != nil {
			return &StageError{"configuration", err}
		}
	}
	var syscallCgroup, fileCgroup, networkCgroup, credentialCgroup, memoryCgroup uint64
	var objects objectScopes
	var activity activityScopes
	scopes := []struct {
		path, stage string
		id          *uint64
		file        *os.File
	}{
		{path: cfg.EvidenceCgroup, stage: "evidence_scope", id: &objects.evidence},
		{path: cfg.TCPFlowCgroup, stage: "tcp_flow_scope", id: &objects.tcpFlow},
		{path: cfg.MutationCgroup, stage: "mutation_scope", id: &objects.files},
		{path: cfg.SocketCgroup, stage: "socket_scope", id: &objects.sockets},
		{path: cfg.ContextCgroup, stage: "context_scope", id: &objects.context},
		{path: cfg.SyscallCgroup, stage: "syscall_scope", id: &syscallCgroup},
		{path: cfg.FileCgroup, stage: "file_scope", id: &fileCgroup},
		{path: cfg.NetworkCgroup, stage: "network_scope", id: &networkCgroup},
		{path: cfg.CredentialCgroup, stage: "credential_scope", id: &credentialCgroup},
		{path: cfg.MemoryCgroup, stage: "memory_scope", id: &memoryCgroup},
		{path: cfg.IPCCgroup, stage: "ipc_scope", id: &activity.ipc},
		{path: cfg.NamespaceCgroup, stage: "namespace_scope", id: &activity.namespace},
		{path: cfg.ModuleCgroup, stage: "module_scope", id: &activity.module},
		{path: cfg.NetNSCgroup, stage: "netns_scope", id: &activity.netns},
		{path: cfg.PipeCgroup, stage: "pipe_scope", id: &activity.pipe},
	}
	closeScopes := func() error {
		var err error
		for i := range scopes {
			if scopes[i].file != nil {
				err = errors.Join(err, scopes[i].file.Close())
				scopes[i].file = nil
			}
		}
		return err
	}
	defer func() { err = cleanup(err, "cgroup_scope_close", closeScopes()) }()
	for i := range scopes {
		scope := &scopes[i]
		if scope.path == "" {
			continue
		}
		file, id, err := openLabCgroup(scope.path)
		if err != nil {
			return &StageError{scope.stage, err}
		}
		scope.file, *scope.id = file, id
	}
	session, err := events.NewUUID(rand.Reader)
	if err != nil {
		return &StageError{"identity", err}
	}
	version, err := sensorVersion()
	if err != nil {
		return &StageError{"sensor_version", err}
	}
	p := profile{objects: objects, ancestry: cfg.Ancestry, syscallCgroup: syscallCgroup, activityScopes: activity, details: cfg.Details, lifecycle: cfg.Lifecycle, fileCgroup: fileCgroup, fileIO: cfg.FileIO, networkCgroup: networkCgroup, networkResults: cfg.NetworkResults, credentialCgroup: credentialCgroup, memoryCgroup: memoryCgroup, endpoint: cfg.EndpointID, session: session, sensor: version}
	if objects != (objectScopes{}) || syscallCgroup != 0 || cfg.Details || cfg.Lifecycle || fileCgroup != 0 || networkCgroup != 0 || credentialCgroup != 0 || memoryCgroup != 0 || activity != (activityScopes{}) {
		boot, err := readSmall("/proc/sys/kernel/random/boot_id", 128)
		p.boot = strings.TrimSpace(boot)
		if err != nil || !events.ValidUUID(p.boot) {
			return &StageError{"boot_identity", errors.New("boot identifier unavailable")}
		}
	}

	if err := preflight(cfg.Details); err != nil {
		return &StageError{"preflight", err}
	}
	if fmt.Sprintf("%x", sha256.Sum256(_ExecBytes)) != ObjectSHA256 {
		return &StageError{"object_integrity", errors.New("embedded object digest mismatch")}
	}
	spec, err := loadExec()
	if err != nil {
		return &StageError{"object", err}
	}
	if cfg.Ancestry {
		if err := spec.Variables[execVarAncestry].Set(uint32(1)); err != nil {
			return &StageError{"object_config", err}
		}
	}
	if cfg.Details {
		if err := spec.Variables[execVarDetails].Set(uint32(1)); err != nil {
			return &StageError{"object_config", err}
		}
	}
	spec.Maps[execMapEvents].MaxEntries = cfg.RingBytes
	kernelBTF, err := btf.LoadSpec("/sys/kernel/btf/vmlinux")
	if err != nil {
		return &StageError{"btf", err}
	}
	if ctx.Err() != nil {
		return nil
	}
	var obj execObjects
	if err = spec.LoadAndAssign(&obj, &ebpf.CollectionOptions{Programs: ebpf.ProgramOptions{KernelTypes: kernelBTF}}); err != nil {
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			return &StageError{"verifier", err}
		}
		return &StageError{"load", err}
	}
	closeObjects := func() error {
		ret := errors.Join(obj.ObserveExec.Close(), obj.Events.Close(), obj.Counters.Close())
		obj = execObjects{}
		return ret
	}
	defer func() { err = cleanup(err, "objects_close", closeObjects()) }()

	reader, err := ringbuf.NewReader(obj.Events)
	if err != nil {
		return &StageError{"ring_reader", err}
	}
	closeReader := func() error {
		if reader == nil {
			return nil
		}
		ret := reader.Close()
		reader = nil
		return ret
	}
	defer func() { err = cleanup(err, "reader_close", closeReader()) }()
	if ctx.Err() != nil {
		return nil
	}
	closeLifecycle := func() error { return nil }
	if cfg.Lifecycle {
		closeLifecycle, err = attachLifecycle(kernelBTF, &obj, cfg.RingBytes)
		if err != nil {
			return err
		}
	}
	closeFiles := func() error { return nil }
	if fileCgroup != 0 {
		closeFiles, err = attachFiles(kernelBTF, &obj, cfg.RingBytes, fileCgroup, cfg.FileIO)
		if err != nil {
			return cleanup(err, "detach", errors.Join(closeLifecycle()))
		}
	}
	closeNetwork := func() error { return nil }
	if networkCgroup != 0 {
		closeNetwork, err = attachNetwork(kernelBTF, &obj, cfg.RingBytes, networkCgroup, cfg.NetworkResults)
		if err != nil {
			return cleanup(err, "detach", errors.Join(closeFiles(), closeLifecycle()))
		}
	}
	closeCredentials := func() error { return nil }
	if credentialCgroup != 0 {
		closeCredentials, err = attachCredentials(kernelBTF, &obj, cfg.RingBytes, credentialCgroup)
		if err != nil {
			return cleanup(err, "detach", errors.Join(closeNetwork(), closeFiles(), closeLifecycle()))
		}
	}
	closeMemory := func() error { return nil }
	if memoryCgroup != 0 {
		closeMemory, err = attachMemory(kernelBTF, &obj, cfg.RingBytes, memoryCgroup)
		if err != nil {
			return cleanup(err, "detach", errors.Join(closeCredentials(), closeNetwork(), closeFiles(), closeLifecycle()))
		}
	}
	closeActivity, err := attachActivity(kernelBTF, &obj, cfg.RingBytes, activity)
	if err != nil {
		return cleanup(err, "detach", errors.Join(closeMemory(), closeCredentials(), closeNetwork(), closeFiles(), closeLifecycle()))
	}
	closeResults, err := attachSyscalls(kernelBTF, &obj, cfg.RingBytes, syscallCgroup, syscallCgroup == objects.evidence)
	if err != nil {
		return cleanup(err, "detach", errors.Join(closeActivity(), closeMemory(), closeCredentials(), closeNetwork(), closeFiles(), closeLifecycle()))
	}
	closeActivityObjects, err := attachObjects(kernelBTF, &obj, cfg.RingBytes, objects)
	if err != nil {
		return cleanup(&StageError{"object_activity", err}, "detach", errors.Join(closeResults(), closeActivity(), closeMemory(), closeCredentials(), closeNetwork(), closeFiles(), closeLifecycle()))
	}
	// Attach the host-wide exec source after the optional hooks so their
	// verifier and attachment work cannot create an exec startup backlog.
	attached, err := link.Tracepoint("sched", tracepoint, obj.ObserveExec, nil)
	if err != nil {
		return cleanup(&StageError{"attach", err}, "detach", errors.Join(closeActivityObjects(), closeResults(), closeActivity(), closeMemory(), closeCredentials(), closeNetwork(), closeFiles(), closeLifecycle()))
	}
	profiles := []string{"process.exec"}
	for _, enabled := range []struct {
		on    bool
		names []string
	}{
		{objects.files != 0, []string{"file.operation"}},
		{objects.sockets != 0, []string{"network.socket", "ipc.unix_socket"}},
		{objects.context != 0, []string{"process.credential_context", "memory.mapping", "namespace.switch"}},
		{objects.evidence != 0, events.EvidenceTypes()},
		{objects.tcpFlow != 0, []string{events.TCPFlowType}},
		{syscallCgroup != 0, []string{"system.syscall_result"}},
		{cfg.Lifecycle, []string{"process.create", "process.exit"}},
		{fileCgroup != 0, []string{"file.open"}}, {cfg.FileIO, []string{"file.read", "file.write"}}, {networkCgroup != 0, []string{"network.connect"}}, {cfg.NetworkResults, []string{"network.connect_result"}},
		{credentialCgroup != 0, []string{"process.credential_commit"}}, {memoryCgroup != 0, []string{"memory.protect"}},
		{activity.ipc != 0, []string{"ipc.socketpair"}}, {activity.namespace != 0, []string{"namespace.uts_create"}},
		{activity.module != 0, []string{"kernel.module_lifecycle"}}, {activity.netns != 0, []string{"namespace.net_create"}}, {activity.pipe != 0, []string{"ipc.pipe"}},
	} {
		if enabled.on {
			profiles = append(profiles, enabled.names...)
		}
	}
	ready := Health{State: "running", SessionID: session, Platform: "linux/amd64", Profiles: profiles, HealthClock: collector.HealthClockMonotonic}
	readyErr := health(ready)
	var counts Counts
	var latency *latencyStats
	if cfg.MeasureLatency {
		latency = &latencyStats{}
		var readyAt unix.Timespec
		if clockErr := unix.ClockGettime(unix.CLOCK_MONOTONIC, &readyAt); clockErr == nil {
			latency.readyAt = uint64(readyAt.Nano())
		}
	}
	var runErr error
	if readyErr == nil {
		var heartbeat func() error
		if cfg.HealthInterval > 0 {
			heartbeat = func() error {
				h := ready
				h.SampledAt = time.Now().UTC().Format(time.RFC3339Nano)
				var instant unix.Timespec
				if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &instant); err != nil {
					return &StageError{"health_clock", err}
				}
				h.SampledMonotonicNS = strconv.FormatInt(instant.Nano(), 10)
				countsCopy := counts
				h.Counts = &countsCopy
				kernel, err := snapshot(obj.Counters)
				if err != nil {
					h.Stage, h.ErrorClass = "counters", "unavailable"
				} else {
					h.Kernel = kernel
				}
				return health(h)
			}
		}
		runErr = consumeWithDelivery(ctx, reader, p, output, &counts, time.Time{}, latency, queue, cfg.HealthInterval, heartbeat)
	} else {
		runErr = &StageError{"diagnostics", readyErr}
	}
	detachErr := errors.Join(closeActivityObjects(), closeResults(), closeActivity(), closeMemory(), closeCredentials(), closeNetwork(), closeFiles(), closeLifecycle(), attached.Close())
	runErr = cleanup(runErr, "detach", detachErr)
	drained := false
	if runErr == nil {
		deadline := time.Now().Add(2 * time.Second)
		if err := reader.Flush(); err != nil {
			runErr = &StageError{"flush", err}
		} else {
			drainErr := consumeWithDelivery(context.Background(), reader, p, output, &counts, deadline, latency, queue, 0, nil)
			drained = drainErr == nil
			runErr = drainErr
		}
	}
	if queue != nil && queue.Len() != 0 {
		counts.Abandoned += uint64(queue.Len())
		queue.Reset()
	}
	kernel, countErr := snapshot(obj.Counters)
	runErr = cleanup(runErr, "counters", countErr)
	reconciled := drained && kernel != nil && reconcile(*kernel, counts)
	if !reconciled && runErr == nil {
		runErr = &StageError{"accounting", errors.New("unresolved event totals")}
	}
	runErr = cleanup(runErr, "reader_close", closeReader())
	runErr = cleanup(runErr, "objects_close", closeObjects())
	runErr = cleanup(runErr, "cgroup_scope_close", closeScopes())
	h := Health{State: "stopped", SessionID: session, Platform: ready.Platform, Profiles: profiles, Kernel: kernel, Counts: &counts, Reconciled: reconciled}
	if latency != nil {
		h.Latency = &latencySummary{CaptureToReader: latency.captureToReader.Summary(), ReaderToWrite: latency.readerToWrite.Summary(), ClockErrors: latency.clockErrors,
			StartupCaptureToReader: latency.startup.Summary(), RunningCaptureToReader: latency.running.Summary()}
	}
	if runErr != nil {
		h.State = "failed"
		h.Stage, h.ErrorClass = Failure(runErr)
	} else if kernel.ReservationFailures != 0 || kernel.Discarded != 0 || counts.Invalid != 0 {
		h.State = "degraded"
	}
	if err := health(h); err != nil {
		if runErr == nil {
			return &StageError{"diagnostics", err}
		}
		return errors.Join(runErr, &StageError{"diagnostics", err})
	}
	return runErr
}

func sensorVersion() (string, error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	if err := errors.Join(err, file.Close()); err != nil {
		return "", err
	}
	return fmt.Sprintf("sha256:%x", hash.Sum(nil)), nil
}

func cleanup(prior error, stage string, next error) error {
	if next == nil {
		return prior
	}
	return errors.Join(prior, &StageError{stage, next})
}

type recordReader interface {
	ReadInto(*ringbuf.Record) error
	SetDeadline(time.Time)
}

func consumeWithDelivery(ctx context.Context, reader recordReader, p profile, output collector.Output, c *Counts, drainEnd time.Time, latency *latencyStats, queue *collector.Queue, interval time.Duration, heartbeat func() error) error {
	draining := !drainEnd.IsZero()
	var record ringbuf.Record
	nextHeartbeat := time.Now().Add(interval)
	write := func(item collector.Entry) error {
		until := item.Received.Add(500 * time.Millisecond)
		if draining && drainEnd.Before(until) {
			until = drainEnd
		}
		if err := output(item.Line, until); err != nil {
			c.WriteFailures++
			return &StageError{"output", err}
		}
		c.Written++
		if latency != nil {
			latency.readerToWrite.Record(uint64(time.Since(item.Received)))
		}
		return nil
	}
	flush := func() error {
		abandoned, err := queue.Drain(write)
		c.Abandoned += uint64(abandoned)
		return err
	}
	for ctx.Err() == nil {
		now := time.Now()
		if draining && !now.Before(drainEnd) {
			return &StageError{"drain", os.ErrDeadlineExceeded}
		}
		if heartbeat != nil && !now.Before(nextHeartbeat) {
			if err := heartbeat(); err != nil {
				return &StageError{"diagnostics", err}
			}
			nextHeartbeat = time.Now().Add(interval)
		}
		deadline := now.Add(200 * time.Millisecond)
		if queue != nil && queue.Len() > 0 {
			flushAt := queue.Oldest().Add(40 * time.Millisecond)
			if !now.Before(flushAt) {
				if err := flush(); err != nil {
					return err
				}
			} else {
				deadline = minTime(deadline, flushAt)
			}
		}
		if draining {
			deadline = minTime(deadline, drainEnd)
		}
		if heartbeat != nil {
			deadline = minTime(deadline, nextHeartbeat)
		}
		reader.SetDeadline(deadline)
		err := reader.ReadInto(&record)
		switch {
		case errors.Is(err, ringbuf.ErrFlushed) && draining:
			if queue != nil {
				return flush()
			}
			return nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			continue
		case err != nil:
			return &StageError{"ring_read", err}
		}
		received := time.Now()
		var receipt unix.Timespec
		var clockErr error
		if latency != nil {
			clockErr = unix.ClockGettime(unix.CLOCK_MONOTONIC, &receipt)
		}
		c.Read++
		event, missing, longName, err := p.decodeAndNormalize(record.RawSample, received, rand.Reader)
		if errors.Is(err, errInvalidRecord) {
			c.Invalid++
			continue
		}
		if err != nil {
			c.ProcessingFailures++
			return &StageError{"normalize", err}
		}
		c.UnavailableFields += missing
		if longName {
			c.FilenameTooLong++
		}
		line, err := event.Line()
		if err != nil {
			c.ProcessingFailures++
			return &StageError{"encode", err}
		}
		if latency != nil {
			latency.recordCapture(binary.LittleEndian.Uint64(record.RawSample[:8]), receipt, clockErr)
		}
		item := collector.Entry{PID: event.Process.PID, Line: line, Received: received}
		if queue == nil {
			if err := write(item); err != nil {
				return err
			}
		} else {
			if err := queue.Add(item); err != nil {
				c.ProcessingFailures++
				return &StageError{"queue", err}
			}
			if queue.Full() {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func snapshot(m *ebpf.Map) (*KernelCounts, error) {
	var perCPU []execExecCounters
	key := uint32(0)
	if err := m.Lookup(&key, &perCPU); err != nil {
		return nil, err
	}
	var c KernelCounts
	for _, cpu := range perCPU {
		var hitWrap, lostWrap, sentWrap, discardWrap uint64
		c.Hits, hitWrap = bits.Add64(c.Hits, cpu.Hits, 0)
		c.ReservationFailures, lostWrap = bits.Add64(c.ReservationFailures, cpu.ReservationFailures, 0)
		c.Submitted, sentWrap = bits.Add64(c.Submitted, cpu.Submitted, 0)
		c.Discarded, discardWrap = bits.Add64(c.Discarded, cpu.Discarded, 0)
		if hitWrap|lostWrap|sentWrap|discardWrap != 0 {
			return nil, errors.New("counter aggregate overflow")
		}
	}
	return &c, nil
}

func reconcile(k KernelCounts, c Counts) bool {
	return k.ReservationFailures <= k.Hits && k.Discarded <= k.Hits-k.ReservationFailures &&
		k.Hits-k.ReservationFailures-k.Discarded == k.Submitted &&
		k.Submitted == c.Read && c.Read == c.Invalid+c.ProcessingFailures+c.WriteFailures+c.Written+c.Abandoned
}
