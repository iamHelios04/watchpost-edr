//go:build linux

package supervisor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"helios.local/edr/internal/spool"
	"helios.local/edr/schema/events"
)

func TestProfileBoundary(t *testing.T) {
	for _, name := range []string{".", "../x", "/", "helios-lab-../../tmp", "system.slice"} {
		if _, err := (DurableProfile{MixedCgroup: name}).resolve(); err == nil {
			t.Fatalf("accepted scope %q", name)
		}
	}
	plain, err := (DurableProfile{}).resolve()
	if err != nil {
		t.Fatal(err)
	}
	mixed := DurableProfile{Lifecycle: true, MixedCgroup: "helios-lab-1f7d4b67-091d-4026-a4fc-d481230b45ad"}.scope("42")
	for _, kind := range mixed.types {
		e := events.Event{Type: kind}
		if plain.allows(e) != (kind == "process.exec") {
			t.Fatal("unexpected default", kind)
		}
		unscoped := kind == "process.exec" || kind == "process.create" || kind == "process.exit"
		if mixed.allows(e) != unscoped {
			t.Fatal("unexpected unscoped authorization", kind)
		}
		e.Extensions.Linux.CgroupID = "43"
		if !unscoped && mixed.allows(e) {
			t.Fatal("scope mismatch accepted", kind)
		}
		e.Extensions.Linux.CgroupID = "42"
		if !mixed.allows(e) {
			t.Fatal("missing authorization", kind)
		}
	}
	if mixed.allows(events.Event{Type: "kernel.module_lifecycle"}) {
		t.Fatal("unrequested profile accepted")
	}
}

func TestMixedDurability(t *testing.T) {
	const session = "1f7d4b67-091d-4026-a4fc-d481230b45ac"
	const endpoint = "1f7d4b67-091d-4026-a4fc-d481230b45ad"
	count := 12
	if os.Getenv("HELIOS_LOCAL_MIXED") == "1" {
		count = 1500
	}
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	limits := spool.Limits{Records: count, Bytes: 4 << 20, Age: time.Hour}
	var key [32]byte
	open := func() *spool.Spool {
		store, err := spool.Open(dir, key[:], limits)
		if err != nil {
			t.Fatal(err)
		}
		return store
	}
	var input bytes.Buffer
	expected := make(map[string][]byte)
	for i := 0; i < count; i++ {
		e := events.Event{
			SchemaVersion: events.Version, EventID: fmt.Sprintf("1f7d4b67-091d-4026-a4fc-%012x", i), SessionID: session,
			Category: "process", Type: "process.exec", Action: "exec", Outcome: "success", Source: events.ExecSource,
			SensorVersion: "synthetic", ObservedAt: "2026-12-15T12:00:00Z",
			Host: events.Host{OS: "linux", Arch: "amd64", EndpointID: endpoint}, Process: events.Process{PID: 1},
			Time:        events.CaptureTime{Clock: "CLOCK_MONOTONIC", Quality: "monotonic_only", MonotonicNS: "1"},
			Extensions:  events.Extensions{Linux: events.Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
			FieldStatus: map[string]string{"process.ppid": "unsupported", "process.entity_id": "redacted", "process.name": "redacted", "process.exec_filename": "redacted", "user.uid": "redacted", "user.gid": "redacted"},
		}
		switch i % 3 {
		case 1:
			e.SchemaVersion, e.Category, e.Type, e.Action, e.Source = events.PipeVersion, "ipc", "ipc.pipe", "create", events.PipeSource
			e.Extensions.Linux.CgroupID = "42"
		case 2:
			e.SchemaVersion, e.Category, e.Type, e.Action, e.Source = events.NetworkVersion, "network", "network.connect", "connect", events.NetworkSource
			e.Network = &events.Network{Family: "ipv4", PeerAddress: "127.0.0.1", PeerPort: 443}
			e.Extensions.Linux.CgroupID = "42"
		}
		line, err := e.Line()
		if err != nil {
			t.Fatal(err)
		}
		expected[e.EventID] = line
		input.Write(line)
	}
	ready := make(chan string, 1)
	ready <- session
	store := open()
	began := time.Now()
	result := observe(context.Background(), &input, endpoint, ready, &durableSession{sink: store, scope: DurableProfile{MixedCgroup: "synthetic", MeasureLatency: true}.scope("42")}, new(atomic.Pointer[time.Time]))
	elapsed := time.Since(began)
	stats := result.durability.Latency
	if stats == nil || stats.ClockErrors != 0 || stats.AppendToSync.Samples != uint64(count) || stats.CaptureToSync.Samples != uint64(count) {
		t.Fatalf("latency accounting: %+v", stats)
	}
	t.Logf("append-to-sync ns %+v", stats.AppendToSync)
	usage := store.Usage()
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if result.err != nil || result.durability.Persisted != uint64(count) || usage.Records != count {
		t.Fatalf("persisted %+v err=%v", usage, result.err)
	}
	reopened := open()
	defer reopened.Close()
	err := reopened.Replay(time.Now(), func(line []byte) error {
		e, err := events.ParseLine(line)
		if err != nil || !bytes.Equal(line, expected[e.EventID]) {
			return fmt.Errorf("corrupt or duplicate replay")
		}
		delete(expected, e.EventID)
		return nil
	})
	if err != nil || len(expected) != 0 {
		t.Fatalf("missing=%d err=%v", len(expected), err)
	}
	t.Logf("persisted=%d bytes=%d elapsed=%s replayed=%d", count, usage.Bytes, elapsed, count)
}

func TestDurableSyscallScope(t *testing.T) {
	if _, err := (DurableProfile{Syscalls: true}).resolve(); err == nil {
		t.Fatal("missing group accepted")
	}
	p := DurableProfile{MixedCgroup: "synthetic", Syscalls: true, Lifecycle: true}
	s := p.scope("42")
	e := events.Event{Type: "system.syscall_result"}
	e.Extensions.Linux.CgroupID = "42"
	if s.types[1] != e.Type || s.args[0] != "-syscall-cgroup" || !s.allows(e) {
		t.Fatal("missing syscall profile")
	}
	p.Syscalls = false
	if p.scope("42").allows(e) {
		t.Fatal("unexpected opt-in")
	}
	e.Extensions.Linux.CgroupID = "43"
	if s.allows(e) {
		t.Fatal("scope escape")
	}
}

func TestDurableAncestry(t *testing.T) {
	if _, err := (DurableProfile{Ancestry: true}).resolve(); err == nil {
		t.Fatal("missing lifecycle")
	}
	s, err := (DurableProfile{Ancestry: true, Lifecycle: true}).resolve()
	if err != nil {
		t.Fatal(err)
	}
	e := events.Event{Type: "process.exec", SchemaVersion: events.AncestryVersion}
	e.Process.EntityID = "entity"
	if !s.allows(e) || (captureScope{}).allows(e) {
		t.Fatal("unrequested identity")
	}
	e.Process.Name = "sensitive"
	if s.allows(e) {
		t.Fatal("unrequested name")
	}
}
