//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/linuxcaps"
	"helios.local/edr/schema/events"
)

const properties = "LoadState,ActiveState,SubState,MainPID,Result,NRestarts,WatchdogUSec,WatchdogTimestampMonotonic,ActiveEnterTimestampMonotonic"

type unitReport struct {
	PriorCaptureUnknown bool   `json:"prior_capture_unknown,omitempty"`
	Capture             string `json:"capture,omitempty"`
	Pressure            string `json:"spool_pressure,omitempty"`
	Delivery            string `json:"delivery,omitempty"`
	State               string `json:"state"`
	Restarts            uint32 `json:"restarts,omitempty"`
	AgeUS               uint64 `json:"heartbeat_age_us,omitempty"`
}

func assessUnit(data string, now uint64) unitReport {
	unknown := unitReport{State: "unknown"}
	fields := map[string]string{}
	var status []string
	statusSeen := false
	for line := range strings.Lines(data) {
		key, val, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if ok && key == "StatusText" {
			if statusSeen {
				return unknown
			}
			statusSeen = true
			if val == "" {
				continue
			}
			status = strings.Fields(val)
			if len(status) != 4 || status[0] != "HELIOS" || !slices.Contains([]string{"normal", "loss"}, status[1]) || !slices.Contains([]string{"normal", "high", "full", "unknown"}, status[2]) || !slices.Contains([]string{"disabled", "starting", "idle", "sending", "retrying", "blocked", "stopped"}, status[3]) {
				return unknown
			}
			continue
		}
		if !ok || fields[key] != "" || val == "" || !strings.Contains(","+properties+",", ","+key+",") {
			return unknown
		}
		fields[key] = val
	}
	if len(fields) != len(strings.Split(properties, ",")) {
		return unknown
	}
	restarts, err := strconv.ParseUint(fields["NRestarts"], 10, 32)
	if err != nil {
		return unknown
	}
	report := unitReport{State: "down", Restarts: uint32(restarts), PriorCaptureUnknown: restarts > 0}
	if fields["LoadState"] != "loaded" || fields["ActiveState"] != "active" || fields["SubState"] != "running" || fields["Result"] != "success" {
		return report
	}
	pid, err := strconv.ParseUint(fields["MainPID"], 10, 31)
	if err != nil || pid < 2 {
		return unknown
	}
	// Only the two reviewed lab watchdog budgets are supported.
	budget := map[string]uint64{"5s": 5000000, "25s": 25000000}[fields["WatchdogUSec"]]
	stamp, err := strconv.ParseUint(fields["WatchdogTimestampMonotonic"], 10, 64)
	if err != nil || stamp == 0 || stamp > now || budget == 0 {
		return unknown
	}
	started, err := strconv.ParseUint(fields["ActiveEnterTimestampMonotonic"], 10, 64)
	if err != nil || started == 0 || started > now {
		return unknown
	}
	report.AgeUS = now - stamp
	report.State = "stale"
	if stamp >= started && report.AgeUS < budget {
		report.State = "running"
		if statusSeen && status == nil {
			return unknown
		}
		if status != nil {
			report.Capture, report.Pressure, report.Delivery = status[1], status[2], status[3]
			if report.Capture != "normal" || report.Pressure != "normal" || !slices.Contains([]string{"disabled", "sending", "idle"}, report.Delivery) {
				report.State = "degraded"
			}
		}
	}
	return report
}

type boundedOutput struct{ data bytes.Buffer }

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > 4096-b.data.Len() {
		return 0, errors.New("oversized systemd response")
	}
	return b.data.Write(p)
}

func queryUnit(endpoint string) unitReport {
	unknown := unitReport{State: "unknown"}
	if !events.ValidUUID(endpoint) {
		return unknown
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemctl", "--system", "--no-pager", "show", "--property="+properties+",StatusText", "helios-durable@"+endpoint+".service")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = 250 * time.Millisecond
	var output boundedOutput
	cmd.Stdout = &output
	var now unix.Timespec
	if cmd.Run() != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &now) != nil {
		return unknown
	}
	return assessUnit(output.data.String(), uint64(now.Nano()/1000))
}

func checkService(endpoint string, out io.Writer) error {
	report := queryUnit(endpoint)
	if err := json.NewEncoder(out).Encode(report); err != nil {
		return err
	}
	if report.State != "running" {
		return errors.New("durable unit unhealthy")
	}
	return nil
}

// systemd invokes this process independently of the main service. A watchdog
// kill can prevent the supervisor from emitting its own terminal receipt.
func reportServiceStop(result string, out io.Writer) error {
	if err := linuxcaps.Clear(); err != nil {
		return err
	}
	switch result {
	case "success":
		return nil
	case "watchdog", "timeout", "oom-kill", "signal", "core-dump", "exit-code", "resources", "protocol":
	default:
		result = "unknown"
	}
	return json.NewEncoder(out).Encode(struct {
		ServiceFailure    string `json:"service_failure"`
		CaptureContinuity string `json:"capture_continuity"`
	}{result, "unknown"})
}
