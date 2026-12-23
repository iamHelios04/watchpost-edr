//go:build linux

package supervisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/schema/events"
)

func TestMissingHeartbeatStopsSession(t *testing.T) {
	path := filepath.Join(t.TempDir(), "silent-sensor")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' '{\"state\":\"running\",\"session_id\":\"1f7d4b67-091d-4026-a4fc-d481230b45ad\"}' >&2\n" +
		"exec /bin/sleep 10\n"
	if err := os.WriteFile(path, []byte(script), 0500); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	result, err := Run(ctx, f, "1f7d4b67-091d-4026-a4fc-d481230b45ad", 6*time.Second, 1, false, nil)
	if err == nil || !strings.Contains(err.Error(), "heartbeat missing") ||
		result.Attempts != 1 || result.Reconciled || result.Heartbeats != 0 {
		t.Fatalf("stale watchdog session reported %+v, %v", result, err)
	}
}

type testSink func([]byte, time.Time) error

func (s testSink) Append(line []byte, now time.Time) error { return s(line, now) }

func TestDurableReceiptCountsOnlySyncedRecords(t *testing.T) {
	const endpoint = "1f7d4b67-091d-4026-a4fc-d481230b45ad"
	const session = "1f7d4b67-091d-4026-a4fc-d481230b45ac"
	for _, tc := range []struct {
		name         string
		sinkErr      error
		wrongSession bool
		recoverAfter int
	}{
		{name: "synced"},
		{name: "full", sinkErr: spool.ErrFull},
		{name: "capacity recovers", recoverAfter: 2},
		{name: "different session", wrongSession: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := events.Event{
				SchemaVersion: events.Version, EventID: "1f7d4b67-091d-4026-a4fc-d481230b45ae", SessionID: session,
				Category: "process", Type: "process.exec", Action: "exec", Outcome: "success", Source: events.ExecSource,
				SensorVersion: "synthetic", ObservedAt: "2026-12-15T12:00:00Z",
				Host:       events.Host{OS: "linux", Arch: "amd64", EndpointID: endpoint},
				Process:    events.Process{PID: 1},
				Time:       events.CaptureTime{Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only", MonotonicNS: "1"},
				Extensions: events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
				FieldStatus: map[string]string{"process.ppid": "unsupported", "process.entity_id": "redacted",
					"process.name": "redacted", "process.exec_filename": "redacted", "user.uid": "redacted", "user.gid": "redacted"},
			}
			if tc.wrongSession {
				e.SessionID = endpoint
			}
			line, err := e.Line()
			if err != nil {
				t.Fatal(err)
			}
			script := "#!/bin/sh\n" +
				"printf '%s\\n' '{\"state\":\"running\",\"session_id\":\"" + session + "\"}' >&2\n" +
				"printf '%s\\n' '" + strings.TrimSuffix(string(line), "\n") + "'\n" +
				"printf '%s\\n' '{\"state\":\"running\",\"session_id\":\"" + session + "\",\"sampled_at\":\"2026-12-15T12:00:00Z\",\"kernel\":{}}' >&2\n" +
				"printf '%s\\n' '{\"state\":\"stopped\",\"session_id\":\"" + session + "\",\"reconciled\":true,\"counts\":{\"written\":1}}' >&2\n"
			path := filepath.Join(t.TempDir(), "sensor")
			if err := os.WriteFile(path, []byte(script), 0500); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			var calls int
			var firstWrite time.Time
			durable := &durableSession{expiry: time.Now().Add(3 * time.Second), recovered: 1, sink: testSink(func(saved []byte, at time.Time) error {
				calls++
				if string(saved) != string(line) || at.IsZero() {
					t.Error("sink did not receive the validated line and storage time")
				}
				if calls == 1 {
					firstWrite = at
				} else if !at.Equal(firstWrite) {
					t.Error("retry changed the storage timestamp")
				}
				if calls <= tc.recoverAfter {
					return spool.ErrFull
				}
				return tc.sinkErr
			})}
			result, err := once(context.Background(), f, endpoint, 3*time.Second, false, false, nil, durable)
			d := result.Durable
			if d == nil || d.Session != session || d.Recovered != 1 {
				t.Fatalf("missing durable receipt: %+v (%v)", d, err)
			}
			switch {
			case tc.wrongSession:
				if err == nil || calls != 0 || !d.UnknownTail || d.Persisted != 0 {
					t.Fatalf("wrong session reached the spool: %+v (%v)", d, err)
				}
			case tc.sinkErr != nil:
				if !errors.Is(err, tc.sinkErr) || calls != 6 || d.StorageRetries != 5 || d.StorageRecoveries != 0 || result.Reconciled || !d.UnknownTail ||
					d.Unconfirmed != 1 || d.Persisted != 0 || d.Failure != "spool_full" {
					t.Fatalf("failed write was not accounted for: %+v (%v)", d, err)
				}
			default:
				if err != nil || calls != 1+tc.recoverAfter || d.StorageRetries != uint64(tc.recoverAfter) || !result.Reconciled || d.UnknownTail || d.Persisted != 1 ||
					d.Unconfirmed != 0 || (d.StorageRecoveries == 1) != (tc.recoverAfter != 0) || d.Collector == nil || d.Collector.Written != d.Persisted {
					t.Fatalf("storage and collector did not reconcile: %+v (%v)", d, err)
				}
			}
		})
	}
}

func TestPauseRecoveryRequiresDelayedDeadlineAndFreshHealth(t *testing.T) {
	for _, tc := range []struct {
		overrun time.Duration
		want    bool
	}{
		{0, false},
		{minimumPauseOverrun - time.Nanosecond, false},
		{minimumPauseOverrun, true},
		{12 * time.Second, true},
		{maximumPauseOverrun, true},
		{maximumPauseOverrun + time.Nanosecond, false},
	} {
		if got := recoverablePause(tc.overrun); got != tc.want {
			t.Errorf("overrun %s: got %v, want %v", tc.overrun, got, tc.want)
		}
	}
	resume := time.Date(2026, 12, 17, 6, 32, 30, 0, time.UTC)
	now := resume.Add(time.Second)
	for _, tc := range []struct {
		sample string
		want   bool
	}{
		{"invalid", false},
		{resume.Add(-time.Nanosecond).Format(time.RFC3339Nano), false},
		{resume.Format(time.RFC3339Nano), true},
		{now.Format(time.RFC3339Nano), true},
		{now.Add(time.Nanosecond).Format(time.RFC3339Nano), false},
	} {
		if got := freshAfterPause(tc.sample, resume, now); got != tc.want {
			t.Errorf("sample %s: got %v, want %v", tc.sample, got, tc.want)
		}
	}
}
