//go:build linux

// Package supervisor runs a bounded, verified lab collector session.
package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"helios.local/edr/internal/collector"
	"helios.local/edr/internal/linuxcaps"
	"helios.local/edr/schema/events"
)

type Result struct {
	Attempts   int    `json:"attempts"`
	Events     uint64 `json:"events"`
	Heartbeats int    `json:"heartbeats"`
	Reconciled bool   `json:"reconciled"`
}

type observed struct {
	events  uint64
	session string
	err     error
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
		last, err = once(ctx, executable, endpoint, duration, dropCapabilities, dropCapabilities && attempts == 1, notify)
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

func once(ctx context.Context, executable *os.File, endpoint string, duration time.Duration, dropCapabilities, dropSupervisor bool, notify func(string) error) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), duration+6*time.Second)
	defer cancel()
	args := []string{"-endpoint-id", endpoint, "-duration", duration.String(), "-health-interval", "1s"}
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
	eventResult := make(chan observed, 1)
	go func() {
		reader := bufio.NewReaderSize(io.LimitReader(eventPipe, 1<<20+1), events.MaxLine+1)
		var count uint64
		var session string
		used := 0
		for {
			line, err := reader.ReadSlice('\n')
			if err == io.EOF && len(line) == 0 {
				eventResult <- observed{events: count, session: session}
				return
			}
			used += len(line)
			if err != nil || used > 1<<20 {
				eventResult <- observed{events: count, err: errors.New("event pipe exceeded its observation bound")}
				cancel()
				return
			}
			e, err := events.ParseLine(line)
			if err != nil || e.Host.EndpointID != endpoint || e.Type != "process.exec" ||
				(session != "" && e.SessionID != session) {
				eventResult <- observed{events: count, err: errors.New("unexpected supervised event")}
				cancel()
				return
			}
			session = e.SessionID
			count++
		}
	}()
	health := make(chan collector.Health)
	healthResult := make(chan error, 1)
	go func() {
		scan := bufio.NewScanner(io.LimitReader(healthPipe, 32769))
		scan.Buffer(make([]byte, 4096), 4096)
		used := 0
		for scan.Scan() {
			used += len(scan.Bytes()) + 1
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
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()
	var result Result
	var session string
	var terminal *collector.Health
	stop := ctx.Done()
	stopping := false
	for {
		select {
		case <-stop:
			stop = nil
			stopping = true
			if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
				return result, err
			}
			timer.Reset(5 * time.Second)
		case <-timer.C:
			cancel()
			if stopping {
				return result, errors.New("collector shutdown timed out")
			}
			return result, errors.New("collector heartbeat missing")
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
				case done := <-eventResult:
					result.Events = done.events
					if done.err != nil {
						cancel()
						return result, done.err
					}
					if done.events > 0 && done.session != session {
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
				return result, nil
			}
			if terminal != nil {
				cancel()
				return result, errors.New("health emitted after terminal status")
			}
			if session == "" {
				if h.State != "running" || !events.ValidUUID(h.SessionID) {
					cancel()
					return result, errors.New("collector did not reach readiness")
				}
				session = h.SessionID
				if !stopping {
					if notify != nil {
						if err := notify("READY=1"); err != nil {
							return result, err
						}
					}
					timer.Reset(3 * time.Second)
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
				result.Heartbeats++
				if !stopping {
					if notify != nil {
						if err := notify("WATCHDOG=1"); err != nil {
							return result, err
						}
					}
					timer.Reset(3 * time.Second)
				}
			case "stopped":
				if !h.Reconciled {
					cancel()
					return result, errors.New("collector terminal accounting is unresolved")
				}
				terminal = &h
			default:
				cancel()
				return result, errors.New("collector shutdown was unhealthy")
			}
		}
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
