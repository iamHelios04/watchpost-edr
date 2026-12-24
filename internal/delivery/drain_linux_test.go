//go:build linux

package delivery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/transport"
	"helios.local/edr/schema/events"
)

const testEndpoint = "dbb7d79b-bc66-4594-8478-200ea25fac09"

type senderFunc func(context.Context, []byte) error

func (f senderFunc) Send(ctx context.Context, line []byte) error { return f(ctx, line) }

func testLine(t *testing.T, id, endpoint string) []byte {
	t.Helper()
	e := events.Event{
		SchemaVersion: events.Version, EventID: id, SessionID: testEndpoint,
		Category: "process", Type: "process.exec", Action: "exec", Outcome: "success",
		Source: events.ExecSource, SensorVersion: "synthetic", ObservedAt: "2026-12-15T12:00:00Z",
		Host:       events.Host{OS: "linux", Arch: "amd64", EndpointID: endpoint},
		Process:    events.Process{PID: 1},
		Time:       events.CaptureTime{Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only", MonotonicNS: "1"},
		Extensions: events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
		FieldStatus: map[string]string{"process.ppid": "unsupported", "process.entity_id": "redacted",
			"process.name": "redacted", "process.exec_filename": "redacted", "user.uid": "redacted", "user.gid": "redacted"},
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func openTestSpool(t *testing.T, records int) *spool.Spool {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	store, err := spool.Open(dir, key[:], spool.Limits{Records: records, Bytes: 16384, Age: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func TestDrainRetriesHeadAndAllowsAppendsWhileWaitingForReceipt(t *testing.T) {
	store := openTestSpool(t, 2)
	const firstID = "a63b38ff-219e-46cb-b3c7-18954d9cf625"
	const secondID = "32008dbf-08f7-4b92-b10e-b783513a8ddf"
	first, second := testLine(t, firstID, testEndpoint), testLine(t, secondID, testEndpoint)
	type attempt struct {
		line   []byte
		result chan error
	}
	attempts := make(chan attempt)
	drain := New(store, senderFunc(func(ctx context.Context, line []byte) error {
		call := attempt{line: line, result: make(chan error, 1)}
		select {
		case attempts <- call:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case err := <-call.result:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}), testEndpoint)
	if err := drain.Append(first, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	done := make(chan Receipt, 1)
	go func() { done <- drain.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	next := func(want []byte) attempt {
		t.Helper()
		select {
		case got := <-attempts:
			if !bytes.Equal(got.line, want) {
				t.Fatal("incorrect record or order during delivery")
			}
			return got
		case <-ctx.Done():
			t.Fatal("delivery did not progress before the timeout")
			return attempt{}
		}
	}
	firstAttempt := next(first)
	if err := drain.Append(second, time.Now()); err != nil || store.Usage().Records != 2 {
		t.Fatalf("append while send blocked failed: %v", err)
	}
	if err := drain.Append(testLine(t, testEndpoint, testEndpoint), time.Now()); !errors.Is(err, spool.ErrFull) {
		t.Fatalf("full queue did not retain its capacity bound: %v", err)
	}
	firstAttempt.result <- errors.New("lost receipt")
	retry := next(first)
	if store.Usage().Records != 2 {
		t.Fatal("an unconfirmed attempt removed a record")
	}
	retry.result <- nil
	rejection := next(second)
	rejection.result <- transport.ErrRejected
	select {
	case result := <-done:
		if result.Attempts != 3 || result.Unconfirmed != 2 || result.Accepted != 1 ||
			result.Retired != 1 || result.Blocked != "peer_rejected" || store.Usage().Records != 1 {
			t.Fatalf("delivery did not retain the rejected record or reconcile: %+v", result)
		}
		done <- result
	case <-ctx.Done():
		t.Fatal("permanent rejection did not stop delivery")
	}
}

func TestDrainRetainsRecordAcrossInterruptedSendAndSpoolReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	limits := spool.Limits{Records: 2, Bytes: 8192, Age: time.Hour}
	store, err := spool.Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	line := testLine(t, "32008dbf-08f7-4b92-b10e-b783513a8ddf", testEndpoint)
	sent := make(chan struct{})
	drain := New(store, senderFunc(func(ctx context.Context, _ []byte) error {
		close(sent)
		<-ctx.Done()
		return ctx.Err()
	}), testEndpoint)
	if err := drain.Append(line, time.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan Receipt, 1)
	go func() { done <- drain.Run(ctx) }()
	select {
	case <-sent:
		cancel()
	case <-ctx.Done():
		t.Fatal("sender never attempted the pending record")
	}
	first := <-done
	if first.Attempts != 1 || first.Unconfirmed != 1 || first.Retired != 0 || store.Usage().Records != 1 {
		t.Fatalf("interrupted send changed durable state: %+v", first)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = spool.Open(dir, key[:], limits)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	drain = New(store, senderFunc(func(_ context.Context, got []byte) error {
		if !bytes.Equal(line, got) {
			t.Error("recovered record changed across restart")
		}
		cancel()
		return nil
	}), testEndpoint)
	second := drain.Run(ctx)
	if second.Attempts != 1 || second.Unconfirmed != 0 || second.Retired != 1 || store.Usage().Records != 0 {
		t.Fatalf("delivery did not finish the pending entry: %+v", second)
	}
}

func TestDrainDoesNotSendExpiredOrMismatchedBacklog(t *testing.T) {
	for _, tc := range []struct {
		name     string
		endpoint string
		age      time.Duration
		blocked  string
	}{
		{"expired", testEndpoint, 2 * time.Hour, "retention_expired"},
		{"mismatched", "32008dbf-08f7-4b92-b10e-b783513a8ddf", 0, "endpoint_mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := openTestSpool(t, 2)
			drain := New(store, senderFunc(func(context.Context, []byte) error {
				t.Fatal("unexpected transmission")
				return nil
			}), testEndpoint)
			line := testLine(t, "a63b38ff-219e-46cb-b3c7-18954d9cf625", tc.endpoint)
			if err := drain.Append(line, time.Now().Add(-tc.age)); err != nil {
				t.Fatal(err)
			}
			result := drain.Run(context.Background())
			if result.Blocked != tc.blocked || result.Attempts != 0 || store.Usage().Records != 1 {
				t.Fatalf("backlog was mishandled: %+v", result)
			}
		})
	}
}

// A valid group-prefix event must survive the shared decoder during append,
// read and retirement. The wire bytes used for acknowledgment stay intact.
func TestDrainRetiresGroupPrefixEvent(t *testing.T) {
	line, err := os.ReadFile("../../schema/events/testdata/compat/group-prefix.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	store := openTestSpool(t, 2)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	drain := New(store, senderFunc(func(_ context.Context, out []byte) error {
		if !bytes.Equal(line, out) {
			t.Fatal("delivery changed audited group bytes")
		}
		cancel()
		return nil
	}), testEndpoint)
	if err := drain.Append(line, time.Now()); err != nil {
		t.Fatal(err)
	}
	receipt := drain.Run(ctx)
	if receipt.Blocked != "" || receipt.Attempts != 1 || receipt.Accepted != 1 || receipt.Retired != 1 ||
		receipt.RetiredByType["process.group_request"] != 1 || store.Usage().Records != 0 {
		t.Fatalf("group event did not survive durable delivery: %+v", receipt)
	}
}
