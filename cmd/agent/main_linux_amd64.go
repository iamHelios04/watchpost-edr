package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"helios.local/edr/internal/labconfig"
	"io"
	"os"
	"os/signal"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/collector"
	"helios.local/edr/internal/linuxcaps"
	"helios.local/edr/sensors/linux/loader"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 1 && args[0] == "-diagnostics" {
		report := loader.Inspect()
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			return 1
		}
		for _, valid := range report.EmbeddedObjects {
			if !valid {
				return 1
			}
		}
		return 0
	}
	// Handle EPIPE as an output error, including on standard descriptors.
	signal.Ignore(unix.SIGPIPE)
	if err := preparePipes(); err != nil {
		return 2
	}
	health := func(h loader.Health) error {
		b, err := json.Marshal(h)
		if err != nil {
			return err
		}
		return pipeWrite(2, append(b, '\n'), time.Now().Add(500*time.Millisecond))
	}
	flags := flag.NewFlagSet("helios-agent", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	endpoint := flags.String("endpoint-id", "", "local endpoint UUIDv4")
	details := flags.Bool("process-details", false, "collect host-wide process details in the isolated lab")
	duration := flags.Duration("duration", 60*time.Second, "bounded lab run duration")
	seal := flags.Bool("seal-collector", false, "restrict collector system calls after service attachment")
	serviceExpiry := flags.Int64("service-expiry", 0, "signed release expiry provided by the lab supervisor")
	ancestry := flags.Bool("process-ancestry", false, "add minimal exec identity and parent to lifecycle observations")
	lifecycle := flags.Bool("process-lifecycle", false, "observe process creation and group termination in the lab")
	tcpFlow := flags.String("tcp-flow-cgroup", "", "scoped outbound TCP state transitions")
	evidence := flags.String("evidence-cgroup", "", "scoped file, IPC, BPF, group, TCP and cross-process observations")
	mutations := flags.String("mutation-cgroup", "", "observe regular file operation requests and vector or iterator transfers")
	sockets := flags.String("socket-cgroup", "", "observe internet and local socket activity without payloads")
	taskContext := flags.String("context-cgroup", "", "observe credential, mapping and namespace activity")
	syscalls := flags.String("syscall-cgroup", "", "observe selected syscall results in this lab cgroup")
	fileCgroup := flags.String("file-cgroup", "", "observe regular-file opens in this relative lab cgroup")
	fileIO := flags.Bool("file-io", false, "also observe successful regular-file reads and writes in the chosen cgroup")
	networkResults := flags.Bool("network-results", false, "include nonzero stream connect returns in the selected network cgroup")
	networkCgroup := flags.String("network-cgroup", "", "observe successful IP stream connects in this lab cgroup")
	credentialCgroup := flags.String("credential-cgroup", "", "observe numeric credential transitions in this lab cgroup")
	memoryCgroup := flags.String("memory-cgroup", "", "observe successful memory protection requests in this lab cgroup")
	ipc := flags.String("ipc-cgroup", "", "observe UNIX socketpairs")
	pipes := flags.String("pipe-cgroup", "", "observe anonymous pipe creation in this cgroup")
	namespaces := flags.String("namespace-cgroup", "", "observe UTS namespace creation")
	netNS := flags.String("netns-cgroup", "", "observe network namespace creation in this cgroup")
	modules := flags.String("module-cgroup", "", "observe module lifecycle phases")
	fair := flags.Bool("fair-queue", false, "round-robin queued output by process within each bounded batch")
	queue := flags.Int("queue-depth", 0, "bounded user-space output queue")
	interval := flags.Duration("health-interval", 0, "optional runtime health interval")
	dropCapabilities := flags.Bool("drop-capabilities", false, "clear Linux capabilities before reporting readiness")
	signedFD := flags.Int("signed-config-fd", -1, "inherited signed configuration pipe")
	keyFD := flags.Int("config-key-fd", -1, "inherited trusted Ed25519 public key pipe")
	stateDir := flags.String("config-state-dir", "", "private persistent signed configuration state")
	installAuthority := flags.Bool("install-config-authority", false, "apply signed configuration authority and exit")
	revision := flags.Uint64("config-min-authority", 0, "minimum trusted configuration authority revision")
	minSequence := flags.Uint64("config-min-sequence", 0, "operator-provided minimum sequence")
	measure := flags.Bool("measure-latency", false, "report bounded lab latency summaries")
	ring := flags.Uint("ring-bytes", loader.DefaultRing, "power-of-two ring capacity")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 ||
		*duration <= 0 || *duration > 120*time.Second || *ring > loader.DefaultRing {
		_ = health(loader.Health{State: "failed", Stage: "configuration", ErrorClass: "invalid"})
		return 2
	}
	cfg := loader.Config{
		EndpointID: *endpoint, Ancestry: *ancestry, EvidenceCgroup: *evidence, TCPFlowCgroup: *tcpFlow, MutationCgroup: *mutations, SocketCgroup: *sockets, ContextCgroup: *taskContext, SyscallCgroup: *syscalls, Details: *details, RingBytes: uint32(*ring), MeasureLatency: *measure, Lifecycle: *lifecycle, FileCgroup: *fileCgroup, FileIO: *fileIO, NetworkCgroup: *networkCgroup, NetworkResults: *networkResults, CredentialCgroup: *credentialCgroup, MemoryCgroup: *memoryCgroup, IPCCgroup: *ipc, NamespaceCgroup: *namespaces, ModuleCgroup: *modules, NetNSCgroup: *netNS, PipeCgroup: *pipes, QueueDepth: *queue, FairQueue: *fair, HealthInterval: *interval,
	}
	now := time.Now()
	deadline := now.Add(*duration)
	if *seal && *serviceExpiry == 0 {
		return 2
	}
	if *serviceExpiry != 0 {
		deadline = time.Unix(*serviceExpiry, 0)
		if !*dropCapabilities || !deadline.After(now) {
			_ = health(loader.Health{State: "failed", Stage: "configuration", ErrorClass: "invalid"})
			return 2
		}
	}
	signedMode, overridden := false, false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "install-config-authority", "config-min-authority", "signed-config-fd", "config-key-fd", "config-min-sequence", "config-state-dir":
			signedMode = true
			if (f.Name == "config-min-authority" && *revision == 0) || (f.Name == "config-min-sequence" && *minSequence == 0) {
				overridden = true
			}
		case "endpoint-id", "drop-capabilities":
		default:
			overridden = true
		}
	})
	var lease labconfig.Lease
	if signedMode {
		var err error
		if !overridden {
			cfg, deadline, err = loadSignedConfig(*signedFD, *keyFD, *endpoint, *minSequence, now, *stateDir, *revision, *installAuthority, &lease)
		}
		if *installAuthority && !overridden && err == nil {
			return 0
		}
		if overridden || err != nil {
			_ = health(loader.Health{State: "failed", Stage: "signed_configuration", ErrorClass: "invalid"})
			return 2
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
	defer stop()
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var withdrawn atomic.Bool
	if *stateDir != "" {
		if err := lease.Check(time.Now()); err != nil {
			_ = health(loader.Health{State: "failed", Stage: "policy_lease", ErrorClass: "invalid"})
			return 2
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			last := time.Now().Unix()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					at := time.Now()
					if at.Unix() < last || lease.Check(at) != nil {
						withdrawn.Store(true)
						cancel()
						return
					}
					last = at.Unix()
				}
			}
		}()
		defer func() { cancel(); <-done }()
	}
	terminalSent := false
	var privilegeErr error
	report := func(h loader.Health) error {
		terminalSent = h.State != "running"
		if *dropCapabilities && h.State == "running" && h.SampledAt == "" {
			privilegeErr = linuxcaps.Clear()
			if privilegeErr == nil && *seal {
				privilegeErr = linuxcaps.SealCollector()
			}
			if privilegeErr != nil {
				return privilegeErr
			}
		}
		if privilegeErr != nil {
			h.Stage, h.ErrorClass = "privilege_drop", "failed"
		}
		if withdrawn.Load() {
			if h.State == "running" {
				return errors.New("configuration withdrawn")
			}
			h.State, h.Stage, h.ErrorClass = "failed", "policy_lease", "withdrawn"
		}
		return health(h)
	}
	output := func(b []byte, deadline time.Time) error { return pipeWrite(1, b, deadline) }
	var sensor collector.Sensor = cfg
	if err := sensor.Run(ctx, output, report); err != nil {
		if !terminalSent {
			stage, class := loader.Failure(err)
			_ = health(loader.Health{State: "failed", Stage: stage, ErrorClass: class})
		}
		return 1
	}
	if withdrawn.Load() {
		return 1
	}
	return 0
}

func preparePipes() error {
	fds := [2]int{1, 2}
	var stats [2]unix.Stat_t
	for i, fd := range fds {
		if err := unix.Fstat(fd, &stats[i]); err != nil {
			return err
		}
		mode, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if err != nil {
			return err
		}
		if stats[i].Mode&unix.S_IFMT != unix.S_IFIFO || mode&unix.O_ACCMODE != unix.O_WRONLY {
			return errors.New("expected dedicated write-only pipes")
		}
	}
	if stats[0].Ino == stats[1].Ino && stats[0].Dev == stats[1].Dev {
		return errors.New("event and health pipes must be distinct")
	}
	for _, fd := range fds {
		if err := unix.SetNonblock(fd, true); err != nil {
			return err
		}
		// An empty write would succeed even if a reader has already closed.
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		if _, err := unix.Poll(poll, 0); err != nil {
			return err
		}
		if poll[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			return errors.New("pipe reader unavailable")
		}
	}
	return nil
}

func pipeWrite(fd int, b []byte, deadline time.Time) error {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	for len(b) != 0 {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return os.ErrDeadlineExceeded
		}
		n, err := unix.Write(fd, b)
		if n > 0 {
			b = b[n:]
		}
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			_, err = unix.Poll(poll, int((remaining+time.Millisecond-1)/time.Millisecond))
			if err != nil && !errors.Is(err, unix.EINTR) {
				return err
			}
		case err != nil:
			return err
		case n == 0:
			return io.ErrShortWrite
		}
	}
	return nil
}
