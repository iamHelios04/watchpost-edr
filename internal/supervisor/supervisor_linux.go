//go:build linux

// Package supervisor runs a bounded, verified lab collector session.
package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/collector"
	"helios.local/edr/internal/linuxcaps"
	"helios.local/edr/internal/spool"
	"helios.local/edr/schema/events"
)

const (
	heartbeatTimeout    = 3 * time.Second
	minimumPauseOverrun = 2 * time.Second
	maximumPauseOverrun = 15 * time.Second
)

// MinimumPauseWatchdog covers a delayed runtime deadline, one fresh-sample
// window, and the interval since the last good heartbeat.
const MinimumPauseWatchdog = 25 * time.Second

type Result struct {
	Attempts   int         `json:"attempts"`
	Events     uint64      `json:"events"`
	Heartbeats int         `json:"heartbeats"`
	Reconciled bool        `json:"reconciled"`
	Durable    *Durability `json:"durability,omitempty"`
}

type PersistenceLatency struct {
	CaptureToSync collector.Distribution    `json:"capture_to_sync"`
	AppendToSync  collector.Distribution    `json:"append_to_sync"`
	ClockErrors   uint64                    `json:"clock_errors"`
	Sensor        *collector.LatencySummary `json:"sensor,omitempty"`
}

// HeartbeatExpiry records what the supervisor saw when it stopped waiting.
type HeartbeatExpiry struct {
	At                    string `json:"at"`
	Trigger               string `json:"trigger"`
	DeadlineOverrunMS     int64  `json:"deadline_overrun_ms"`
	PersistenceInFlightMS *int64 `json:"persistence_in_flight_ms,omitempty"`
	AwaitingFreshSample   bool   `json:"awaiting_fresh_sample"`
}

type Durability struct {
	HeartbeatExpiry   *HeartbeatExpiry        `json:"heartbeat_expiry,omitempty"`
	ParentChanges     uint64                  `json:"observed_parent_changes,omitempty"`
	ParentGaps        uint64                  `json:"parent_comparison_gaps,omitempty"`
	StorageRetries    uint64                  `json:"storage_retries,omitempty"`
	StorageRecoveries uint64                  `json:"storage_recoveries,omitempty"`
	PersistedByType   map[string]uint64       `json:"persisted_by_type,omitempty"`
	UnconfirmedType   string                  `json:"unconfirmed_type,omitempty"`
	CountedLoss       bool                    `json:"counted_loss,omitempty"`
	Latency           *PersistenceLatency     `json:"latency,omitempty"`
	Persisted         uint64                  `json:"persisted"`
	Unconfirmed       uint64                  `json:"unconfirmed"`
	Failure           string                  `json:"failure,omitempty"`
	UnknownTail       bool                    `json:"unknown_tail"`
	Session           string                  `json:"session_id,omitempty"`
	HealthGaps        int                     `json:"health_gaps,omitempty"`
	Recovered         int                     `json:"recovered_partial_writes"`
	Kernel            *collector.KernelCounts `json:"kernel,omitempty"`
	Collector         *collector.Counts       `json:"collector,omitempty"`
}

type DurableSink interface {
	Append([]byte, time.Time) error
}

type durableSession struct {
	scope         captureScope
	expiry        time.Time
	sink          DurableSink
	recovered     int
	pauseRecovery bool
}

type observed struct {
	events     uint64
	session    string
	err        error
	durability Durability
}

// Run uses an already checked executable descriptor. The verification runner
// validates and counts local event lines without storing their contents.
func Run(ctx context.Context, executable *os.File, endpoint string, duration time.Duration, attempts int, dropCapabilities bool, notify func(string) error) (Result, error) {
	if !events.ValidUUID(endpoint) || duration < 2*time.Second || duration > 20*time.Second || attempts < 1 || attempts > 2 {
		return Result{}, errors.New("invalid supervision budget")
	}
	var last Result
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		last, err = once(ctx, executable, endpoint, duration, dropCapabilities, dropCapabilities && attempts == 1, notify, nil)
		last.Attempts = attempt
		if err == nil || ctx.Err() != nil || attempt == attempts {
			return last, err
		}
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return last, err
}

// RunDurable runs one signed session without periodic observation gaps.
// Only complete records synced by the sink count toward the durable receipt.
func RunDurable(ctx context.Context, executable *os.File, endpoint string, expiry time.Time, sink DurableSink, recovered int, pauseRecovery bool, profile DurableProfile, notify func(string) error) (Result, error) {
	if !events.ValidUUID(endpoint) || time.Until(expiry) < 2*time.Second || sink == nil {
		return Result{}, errors.New("invalid durable supervision configuration")
	}
	scope, err := profile.resolve()
	if err != nil {
		return Result{}, err
	}
	result, err := once(ctx, executable, endpoint, time.Until(expiry), true, true, notify,
		&durableSession{scope: scope, expiry: expiry, sink: sink, recovered: recovered, pauseRecovery: pauseRecovery})
	result.Attempts = 1
	return result, err
}

func once(ctx context.Context, executable *os.File, endpoint string, duration time.Duration, dropCapabilities, dropSupervisor bool, notify func(string) error, durable *durableSession) (result Result, runErr error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	deadline := time.Now().Add(duration)
	if durable != nil {
		deadline = durable.expiry
	}
	runCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline.Add(6*time.Second))
	defer cancel()
	args := []string{"-endpoint-id", endpoint, "-duration", duration.String(), "-health-interval", "1s"}
	if durable != nil {
		args = []string{"-endpoint-id", endpoint, "-service-expiry", strconv.FormatInt(deadline.Unix(), 10), "-health-interval", "1s"}
		args = append(args, durable.scope.args...)
	}
	if dropCapabilities {
		args = append(args, "-drop-capabilities")
	}
	cmd := exec.CommandContext(runCtx, "/proc/self/fd/3", args...)
	cmd.ExtraFiles = []*os.File{executable}
	cmd.Env = []string{"GOMAXPROCS=1"}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 4 * time.Second
	eventPipe, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, err
	}
	defer eventPipe.Close()
	healthPipe, err := cmd.StderrPipe()
	if err != nil {
		return Result{}, err
	}
	defer healthPipe.Close()
	if err := cmd.Start(); err != nil {
		return Result{}, err
	}
	waited := false
	defer func() {
		cancel()
		if !waited {
			_ = cmd.Wait()
		}
	}()

	// With one attempt, the launcher no longer needs startup privileges.
	if dropSupervisor {
		if err := linuxcaps.Clear(); err != nil {
			return Result{}, err
		}
	}
	ready := make(chan string, 1)
	eventDone := make(chan struct{})
	failed := make(chan error, 1)
	var receipt observed
	var writeSince atomic.Pointer[time.Time]
	var healthGaps int
	var expired *HeartbeatExpiry
	go func() {
		defer close(eventDone)
		receipt = observe(runCtx, eventPipe, endpoint, ready, durable, &writeSince)
		if receipt.err != nil {
			failed <- receipt.err
		}
	}()
	defer func() {
		cancel()
		_ = eventPipe.Close()
		<-eventDone
		result.Events = receipt.events
		if durable != nil {
			receipt.durability.UnknownTail = !result.Reconciled
			receipt.durability.Recovered = durable.recovered
			receipt.durability.HealthGaps = healthGaps
			receipt.durability.HeartbeatExpiry = expired
			if receipt.durability.Failure == "" {
				switch {
				case errors.Is(runErr, errStartupTimeout):
					receipt.durability.Failure = "startup_timeout"
				case errors.Is(runErr, errHeartbeatMissing):
					receipt.durability.Failure = "heartbeat_missing"
				}
			}
			if result.Durable != nil {
				receipt.durability.CountedLoss = result.Durable.CountedLoss
				receipt.durability.Kernel = result.Durable.Kernel
				receipt.durability.Collector = result.Durable.Collector
				if receipt.durability.Latency != nil && result.Durable.Latency != nil {
					receipt.durability.Latency.Sensor = result.Durable.Latency.Sensor
				}
			}
			result.Durable = &receipt.durability
		}
	}()
	health := make(chan collector.Health)
	healthResult := make(chan error, 1)
	go func() {
		var reader io.Reader = healthPipe
		if durable == nil {
			reader = io.LimitReader(healthPipe, 32769)
		}
		scan := bufio.NewScanner(reader)
		scan.Buffer(make([]byte, 4096), 4096)
		used := 0
		for scan.Scan() {
			if durable == nil {
				used += len(scan.Bytes()) + 1
			}
			var h collector.Health
			if used > 32768 || json.Unmarshal(scan.Bytes(), &h) != nil {
				healthResult <- errors.New("invalid supervised health message")
				close(health)
				return
			}
			select {
			case health <- h:
			case <-runCtx.Done():
				healthResult <- runCtx.Err()
				close(health)
				return
			}
		}
		healthResult <- scan.Err()
		close(health)
	}()
	startupTimeout := 4 * time.Second
	heartbeatDeadline := time.Now().Add(startupTimeout)
	timer := time.NewTimer(startupTimeout)
	armAt := func(deadline time.Time) {
		heartbeatDeadline = deadline
		timer.Reset(time.Until(deadline))
	}
	arm := func(d time.Duration) { armAt(time.Now().Add(d)) }
	defer timer.Stop()
	var session string
	var terminal *collector.Health
	stop := ctx.Done()
	stopping := false
	var samples heartbeatSamples
	var witness *schedulingWitness
	if durable != nil && durable.pauseRecovery {
		var stopWitness func()
		witness, stopWitness = watchScheduling()
		defer stopWitness()
	}
	recoverPause := func(now time.Time) bool {
		overrun := now.Sub(heartbeatDeadline)
		if witness == nil || session == "" || stopping || terminal != nil ||
			!samples.resumedWall.IsZero() || !recoverablePause(overrun, witness.overlaps(heartbeatDeadline, now)) {
			return false
		}
		if err := samples.resume(now, heartbeatMonotonicNS); err != nil {
			return false
		}
		healthGaps++
		arm(heartbeatTimeout)
		return true
	}
	recordExpiry := func(trigger string, now time.Time) {
		if durable == nil {
			return
		}
		expired = &HeartbeatExpiry{At: now.UTC().Format(time.RFC3339Nano), Trigger: trigger,
			DeadlineOverrunMS:   max(0, now.Sub(heartbeatDeadline).Milliseconds()),
			AwaitingFreshSample: !samples.resumedWall.IsZero(),
		}
		if began := writeSince.Load(); began != nil {
			elapsed := max(0, now.Sub(*began).Milliseconds())
			expired.PersistenceInFlightMS = &elapsed
		}
	}
	for {
		select {
		case <-stop:
			stop = nil
			stopping = true
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return result, err
			}
			arm(5 * time.Second)
		case <-timer.C:
			now := time.Now()
			if recoverPause(now) {
				continue
			}
			if stopping {
				cancel()
				return result, errors.New("collector shutdown timed out")
			}
			cancel()
			if session == "" {
				recordExpiry("startup", now)
				return result, errStartupTimeout
			}
			recordExpiry("timer", now)
			return result, errHeartbeatMissing
		case err := <-failed:
			return result, err
		case <-runCtx.Done():
			return result, runCtx.Err()
		case h, ok := <-health:
			if !ok {
				if err := <-healthResult; err != nil {
					cancel()
					return result, err
				}
				if terminal == nil {
					cancel()
					return result, errors.New("collector health ended without terminal state")
				}
				select {
				case <-eventDone:
					result.Events = receipt.events
					if receipt.err != nil {
						return result, receipt.err
					}
					if receipt.events > 0 && receipt.session != session {
						return result, errors.New("event and health sessions did not match")
					}
				case <-runCtx.Done():
					return result, runCtx.Err()
				}
				waited = true
				if err := cmd.Wait(); err != nil {
					return result, err
				}
				if terminal.Counts == nil || terminal.Counts.Written != result.Events || (!stopping && result.Heartbeats == 0) {
					return result, errors.New("supervisor receipt did not reconcile")
				}
				result.Reconciled = true
				if terminal.State == "degraded" {
					return result, errors.New("collector reported counted event loss")
				}
				return result, nil
			}
			if terminal != nil {
				cancel()
				return result, errors.New("health emitted after terminal status")
			}
			if session == "" {
				if now := time.Now(); !stopping && !now.Before(heartbeatDeadline) {
					recordExpiry("startup", now)
					return result, errStartupTimeout
				}
				if h.State != "running" || !events.ValidUUID(h.SessionID) {
					cancel()
					return result, errors.New("collector did not reach readiness")
				}
				if durable != nil && len(durable.scope.types) > 0 && !slices.Equal(h.Profiles, durable.scope.types) {
					cancel()
					return result, errors.New("collector readiness profile mismatch")
				}
				if h.HealthClock != "" && h.HealthClock != collector.HealthClockMonotonic ||
					h.SampledAt != "" || h.SampledMonotonicNS != "" {
					return result, errors.New("invalid readiness health clock")
				}
				samples.clock = h.HealthClock
				session = h.SessionID
				ready <- session
				if !stopping {
					if since := writeSince.Load(); since != nil && time.Since(*since) > 3*time.Second {
						return result, errors.New("durable write stalled")
					}
					if notify != nil {
						if err := notify("READY=1"); err != nil {
							return result, err
						}
					}
					arm(heartbeatTimeout)
				}
				continue
			}
			if h.SessionID != session {
				cancel()
				return result, errors.New("collector session changed")
			}
			switch h.State {
			case "running":
				if h.SampledAt == "" || h.Kernel == nil || h.Reconciled || h.Stage != "" {
					cancel()
					return result, errors.New("runtime health is incomplete")
				}
				now := time.Now()
				if !stopping && !now.Before(heartbeatDeadline) && !recoverPause(now) {
					recordExpiry("late_sample", now)
					return result, errHeartbeatMissing
				}
				remaining, err := samples.remaining(h, now, heartbeatMonotonicNS)
				if err != nil {
					return result, err
				}
				if remaining == 0 {
					continue
				}
				result.Heartbeats++
				if !stopping {
					if since := writeSince.Load(); since != nil && time.Since(*since) > 3*time.Second {
						return result, errors.New("durable write stalled")
					}
					if notify != nil {
						message := "WATCHDOG=1"
						if durable != nil && (h.Kernel.ReservationFailures != 0 || h.Kernel.Discarded != 0 || h.Counts != nil && h.Counts.Invalid != 0) {
							message += "\nSTATUS=HELIOS capture_loss"
						}
						if err := notify(message); err != nil {
							return result, err
						}
					}
					armAt(now.Add(remaining))
				}
			case "stopped", "degraded":
				if h.State == "degraded" && (durable == nil || h.Kernel == nil || h.Counts == nil || h.Kernel.ReservationFailures == 0 && h.Kernel.Discarded == 0 && h.Counts.Invalid == 0) {
					return result, errors.New("unexplained degraded collector")
				}
				if !h.Reconciled {
					cancel()
					return result, errors.New("collector terminal accounting is unresolved")
				}
				terminal = &h
				if durable != nil {
					result.Durable = &Durability{Kernel: h.Kernel, Collector: h.Counts, CountedLoss: h.State == "degraded"}
					if durable.scope.measure {
						result.Durable.Latency = &PersistenceLatency{Sensor: h.Latency}
					}
				}
			default:
				cancel()
				return result, errors.New("collector shutdown was unhealthy")
			}
		}
	}
}

var errHeartbeatMissing = errors.New("collector heartbeat missing")
var errStartupTimeout = errors.New("collector readiness deadline expired")

func recoverablePause(overrun time.Duration, witnessed bool) bool {
	return overrun >= 0 && overrun <= maximumPauseOverrun &&
		(overrun >= minimumPauseOverrun || witnessed)
}

func observe(ctx context.Context, pipe io.Reader, endpoint string, ready <-chan string, durable *durableSession, writeSince *atomic.Pointer[time.Time]) (result observed) {
	if durable == nil {
		pipe = io.LimitReader(pipe, 1<<20+1)
	} else {
		select {
		case result.session = <-ready:
			result.durability.Session = result.session
		case <-ctx.Done():
			result.err = ctx.Err()
			return result
		}
	}
	parents := parentWindow{}
	var capture, appends collector.Histogram
	if durable != nil && durable.scope.measure {
		result.durability.Latency = &PersistenceLatency{}
		defer func() {
			result.durability.Latency.CaptureToSync = capture.Summary()
			result.durability.Latency.AppendToSync = appends.Summary()
		}()
	}
	reader := bufio.NewReaderSize(pipe, events.MaxLine+1)
	used := 0
	for {
		line, err := reader.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return result
		}
		if durable == nil {
			used += len(line)
		}
		if err != nil || used > 1<<20 {
			result.err = errors.New("event pipe exceeded its observation bound")
			return result
		}
		e, err := events.ParseLine(line)
		if err != nil || e.Host.EndpointID != endpoint || (durable == nil && e.Type != "process.exec") || (durable != nil && !durable.scope.allows(e)) ||
			(result.session != "" && e.SessionID != result.session) {
			result.err = errors.New("unexpected supervised event")
			return result
		}
		result.session = e.SessionID
		result.events++
		if durable != nil {
			if durable.scope.workload != nil && e.Extensions.Linux.CgroupID != "" {
				// Refuse to drop unknown fields when enriching a future wire format.
				original, encodeErr := e.Line()
				if encodeErr != nil || !bytes.Equal(original, line) {
					result.err = errors.New("noncanonical scoped event")
					return result
				}
				if e.SchemaVersion != events.ExtendedActivityVersion {
					e.SchemaVersion = events.EvidenceVersion
				}
				e.Extensions.Linux.Workload = durable.scope.workload
				line, err = e.Line()
				if err != nil {
					result.err = err
					return result
				}
			}
			now := time.Now()
			writeSince.Store(&now)
			err := durable.sink.Append(line, now)
			// Retry the identical event and timestamp only for explicit capacity
			// failures. Never replay ambiguous I/O or an authentication failure.
			retried := false
			for delay := 25 * time.Millisecond; delay <= 400*time.Millisecond && errors.Is(err, spool.ErrFull); delay *= 2 {
				select {
				case <-ctx.Done():
				case <-time.After(delay):
				}
				if ctx.Err() != nil {
					break
				}
				result.durability.StorageRetries++
				retried = true
				err = durable.sink.Append(line, now)
			}
			if retried && err == nil {
				result.durability.StorageRecoveries++
			}
			writeSince.Store(nil)
			if err != nil {
				result.durability.Unconfirmed++
				result.durability.UnconfirmedType = e.Type
				result.durability.Failure = persistenceClass(err)
				result.err = err
				return result
			}
			result.durability.Persisted++
			if durable.scope.ancestry {
				parents.observe(e, &result.durability)
			}
			if result.durability.PersistedByType == nil {
				result.durability.PersistedByType = make(map[string]uint64)
			}
			result.durability.PersistedByType[e.Type]++
			if stats := result.durability.Latency; stats != nil {
				appends.Record(uint64(time.Since(now)))
				var ts unix.Timespec
				clockErr := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
				start, parseErr := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
				if clockErr != nil || parseErr != nil || ts.Nano() < 0 || uint64(ts.Nano()) < start {
					stats.ClockErrors++
				} else {
					capture.Record(uint64(ts.Nano()) - start)
				}
			}
		}
	}
}

func persistenceClass(err error) string {
	switch {
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return "disk_full"
	case errors.Is(err, spool.ErrFull):
		return "spool_full"
	default:
		return "storage_error"
	}
}

// SystemdNotifier returns a bounded sender for a service-manager notify socket.
func SystemdNotifier(addr string) (func(string) error, error) {
	if len(addr) < 2 || len(addr) > 107 || (addr[0] != '/' && addr[0] != '@') {
		return nil, errors.New("invalid systemd notify socket")
	}
	return func(state string) error {
		dialer := net.Dialer{Timeout: 250 * time.Millisecond}
		conn, err := dialer.Dial("unixgram", addr)
		if err != nil {
			return err
		}
		if err = conn.SetWriteDeadline(time.Now().Add(250 * time.Millisecond)); err == nil {
			_, err = io.WriteString(conn, state)
		}
		return errors.Join(err, conn.Close())
	}, nil
}
