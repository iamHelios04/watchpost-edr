//go:build linux && amd64

package loader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
	"helios.local/edr/schema/events"
)

func minimalRecord() []byte {
	b := make([]byte, 248)
	binary.LittleEndian.PutUint64(b[0:8], 1234)
	binary.LittleEndian.PutUint32(b[16:20], 51)
	binary.LittleEndian.PutUint16(b[32:34], 1)
	binary.LittleEndian.PutUint16(b[34:36], 248)
	return b
}

func TestNativeABI(t *testing.T) {
	b := minimalRecord()
	o, err := decode(b, false)
	if err != nil || o.monotonic != 1234 || o.pid != 51 {
		t.Fatalf("decoded %+v, %v", o, err)
	}
	var counters execExecCounters
	if unsafe.Sizeof(counters) != 32 || unsafe.Offsetof(counters.Submitted) != 16 {
		t.Fatal("counter ABI changed")
	}
	for name, offset := range map[string]int{"version": 32, "size": 34, "flags": 39, "tgid": 19, "body": 56} {
		t.Run(name, func(t *testing.T) {
			c := bytes.Clone(b)
			c[offset] = 255
			if _, err := decode(c, false); err == nil {
				t.Fatal("invalid ABI accepted")
			}
		})
	}
	for _, sample := range [][]byte{b[1:], append(bytes.Clone(b), 0)} {
		if _, err := decode(sample, false); err == nil {
			t.Fatal("invalid ABI length accepted")
		}
	}
}

func FuzzNativeABI(f *testing.F) {
	f.Add(minimalRecord(), false)
	f.Add([]byte{}, true)
	f.Fuzz(func(t *testing.T, b []byte, details bool) {
		o, err := decode(b, details)
		if err == nil && (len(b) != legacyRecordSize && len(b) != recordSize || o.pid == 0) {
			t.Fatal("decoded an invalid observation")
		}
	})
}

func TestLiveMetadataParser(t *testing.T) {
	for _, id := range []int{323, 901} {
		format := fmt.Sprintf("name: sched_process_exec\nID: %d\n"+
			"field:__data_loc char[] filename; offset:8; size:4; signed:0;\n"+
			"field:pid_t old_pid; offset:16; size:4; signed:1;\n", id)
		if err := traceFormat(fmt.Sprint(id), format, true); err != nil {
			t.Fatal(err)
		}
		if err := traceFormat("222", format, true); err == nil {
			t.Fatal("mismatched ID was accepted")
		}
		shifted := string(bytes.ReplaceAll([]byte(format), []byte("offset:8"), []byte("offset:24")))
		if err := traceFormat(fmt.Sprint(id), shifted, false); err != nil {
			t.Fatal(err)
		}
		if err := traceFormat(fmt.Sprint(id), shifted, true); err == nil {
			t.Fatal("moved filename field was accepted")
		}
	}
}

func TestNormalizationIdentity(t *testing.T) {
	p := testProfile(true)
	b := minimalRecord()
	binary.LittleEndian.PutUint64(b[8:16], 456)
	binary.LittleEndian.PutUint32(b[20:24], 21)
	binary.LittleEndian.PutUint32(b[36:40], hasParent|hasCreds|hasComm|hasFilename|hasStart)
	copy(b[40:], "true")
	copy(b[56:], "./true")
	o, err := decode(b, true)
	if err != nil {
		t.Fatal(err)
	}
	var entropy [48]byte
	entropy[16], entropy[32] = 1, 2
	random := bytes.NewReader(entropy[:])
	first, missing, err := p.normalize(o, time.Unix(1000, 0), random)
	if err != nil || missing != 0 || *first.Process.PPID != 21 || *first.User.UID != 0 ||
		first.Process.Name != "true" || first.Process.ExecFilename != "./true" {
		t.Fatalf("normalized %+v, missing %d, error %v", first, missing, err)
	}
	second, _, err := p.normalize(o, time.Unix(999, 0), random)
	if err != nil || first.Process.EntityID != second.Process.EntityID || first.EventID == second.EventID ||
		first.ObservedAt <= second.ObservedAt || first.Time != second.Time {
		t.Fatalf("clock jump or repeat changed identity: %+v, %v", second, err)
	}
	o.start++
	third, _, err := p.normalize(o, time.Unix(999, 0), random)
	if err != nil || first.Process.EntityID == third.Process.EntityID {
		t.Fatalf("PID reuse was conflated: %v", err)
	}
	encoded, err := first.Line()
	if err != nil {
		t.Fatal(err)
	}
	got, err := events.ParseLine(encoded)
	if err != nil || got.EventID != first.EventID || got.Process.EntityID != first.Process.EntityID {
		t.Fatalf("replay changed original identity: %v", err)
	}
}

func TestConsumeAndAccounting(t *testing.T) {
	var c Counts
	reader := &fakeReader{samples: [][]byte{[]byte("bad"), minimalRecord()}}
	err := consumeWithDelivery(context.Background(), reader, testProfile(false), func(b []byte, deadline time.Time) error {
		if _, err := events.ParseLine(b); err != nil || time.Until(deadline) > 500*time.Millisecond {
			t.Fatalf("invalid sink input: %v", err)
		}
		return os.ErrDeadlineExceeded
	}, &c, time.Now().Add(time.Second), nil, nil, 0, nil)
	if !errors.Is(err, os.ErrDeadlineExceeded) || c.Read != 2 || c.Invalid != 1 || c.WriteFailures != 1 ||
		!reconcile(KernelCounts{Hits: 3, ReservationFailures: 1, Submitted: 2}, c) ||
		reconcile(KernelCounts{Hits: 4, ReservationFailures: 1, Submitted: 3}, c) {
		t.Fatalf("counts %+v, err %v", c, err)
	}
	if err := consumeWithDelivery(context.Background(), &fakeReader{}, testProfile(false), nil, &c, time.Now().Add(time.Second), nil, nil, 0, nil); err != nil {
		t.Fatalf("clean drain: %v", err)
	}
	if err := consumeWithDelivery(context.Background(), &fakeReader{}, testProfile(false), nil, &c, time.Now().Add(-time.Second), nil, nil, 0, nil); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired drain: %v", err)
	}
}

func testProfile(details bool) profile {
	return profile{details: details, endpoint: "11111111-1111-4111-8111-111111111111",
		session: "22222222-2222-4222-8222-222222222222", boot: "33333333-3333-4333-8333-333333333333",
		sensor: "fixture"}
}

type fakeReader struct{ samples [][]byte }

func (*fakeReader) SetDeadline(time.Time) {}
func (r *fakeReader) ReadInto(record *ringbuf.Record) error {
	if len(r.samples) == 0 {
		return ringbuf.ErrFlushed
	}
	record.RawSample = r.samples[0]
	r.samples = r.samples[1:]
	return nil
}

func TestObjectDigestAndSpec(t *testing.T) {
	if got := fmt.Sprintf("%x", sha256.Sum256(_ExecBytes)); got != ObjectSHA256 {
		t.Fatalf("embedded SHA-256 changed: %s", got)
	}
	spec, err := loadExec()
	if err != nil {
		t.Fatal(err)
	}
	var details uint32
	if err := spec.Variables[execVarDetails].Get(&details); err != nil || details != 0 {
		t.Fatalf("embedded object is not minimized by default: details %d, error %v", details, err)
	}
	if spec.Maps[execMapEvents].MaxEntries != DefaultRing ||
		spec.Maps[execMapCounters].ValueSize != 32 ||
		spec.Programs[execProgObserveExec].SectionName != "tracepoint/sched/sched_process_exec" {
		t.Fatal("object layout, ring size or entrypoint changed")
	}
}

func TestLatencyBounds(t *testing.T) {
	stats := latencyStats{readyAt: 1100}
	stats.recordCapture(1000, unix.Timespec{Nsec: 1500}, nil)
	stats.recordCapture(1000, unix.Timespec{Nsec: 999}, nil)
	stats.recordCapture(1000, unix.Timespec{}, unix.EINVAL)
	stats.recordCapture(1100, unix.Timespec{Nsec: 1120}, nil)
	if stats.startup.Summary().Samples != 1 || stats.startup.Summary().MaxNS != 500 || stats.running.Summary().Samples != 1 || stats.running.Summary().MaxNS != 20 {
		t.Fatalf("readiness boundary lost an observation: %+v", stats)
	}
	got := stats.captureToReader.Summary()
	if got.Samples != 2 || got.MaxNS != 500 || got.P95UpperNS != 500 || stats.clockErrors != 2 {
		t.Fatalf("incorrect latency accounting: %+v, errors %d", got, stats.clockErrors)
	}
}

func TestDetailFieldByteValidation(t *testing.T) {
	b := minimalRecord()
	binary.LittleEndian.PutUint32(b[36:40], hasComm|hasFilename)
	copy(b[40:], []byte{'a', '\\', 0xff, 0})
	copy(b[56:], bytes.Repeat([]byte{'x'}, 192))
	o, err := decode(b, true)
	if err != nil || o.comm != "" || o.filename != "" {
		t.Fatalf("unsafe field leaked or rejected the required fields: %+v, %v", o, err)
	}
}

func TestTerminalFailuresPreserveCause(t *testing.T) {
	first := &StageError{"output", unix.EPIPE}
	closeErr := errors.New("injected detach failure")
	if got := cleanup(nil, "detach", closeErr); !errors.Is(got, closeErr) {
		t.Fatalf("detach failure lost: %v", got)
	} else if stage, _ := Failure(got); stage != "detach" {
		t.Fatalf("unexpected detach stage %q", stage)
	}
	joined := cleanup(first, "detach", closeErr)
	stage, class := Failure(joined)
	if stage != "output" || class != "broken_pipe" ||
		!errors.Is(joined, unix.EPIPE) || !errors.Is(joined, closeErr) {
		t.Fatalf("terminal error lost context: %v", joined)
	}
}

func TestObjectIntegrityNativePreflight(t *testing.T) {
	if os.Getenv("HELIOS_TEST_NATIVE_PRECHECK") != "1" {
		t.Skip("requires the isolated lab and read access to tracefs")
	}
	// Run must reject an incorrectly embedded object before any BPF kernel call.
	pristine := _ExecBytes
	defer func() { _ExecBytes = pristine }()
	_ExecBytes = bytes.Clone(_ExecBytes)
	_ExecBytes[0] ^= 1
	cfg := Config{EndpointID: "11111111-1111-4111-8111-111111111111", RingBytes: DefaultRing}
	err := cfg.Run(context.Background(), nil, func(Health) error {
		t.Fatal("corrupt object reported health")
		return nil
	})
	stage, _ := Failure(err)
	if err == nil || stage != "object_integrity" {
		t.Fatalf("expected object integrity refusal, got %v", err)
	}
}

func TestLifecycleRecordAndIdentity(t *testing.T) {
	p := testProfile(false)
	p.lifecycle = true
	b := minimalRecord()
	binary.LittleEndian.PutUint64(b[8:16], 789)
	binary.LittleEndian.PutUint32(b[20:24], 25)
	binary.LittleEndian.PutUint32(b[36:40], hasParent|hasStart|processCreation)
	created, err := decode(b, false)
	if err != nil {
		t.Fatal(err)
	}
	var entropy [32]byte
	entropy[16] = 1
	random := bytes.NewReader(entropy[:])
	fork, missing, err := p.normalize(created, time.Unix(1000, 0), random)
	if err != nil || missing != 0 || fork.Type != "process.create" || *fork.Process.PPID != 25 {
		t.Fatalf("creation returned %+v, %v", fork, err)
	}
	binary.LittleEndian.PutUint32(b[20:24], 0)
	binary.LittleEndian.PutUint32(b[36:40], hasStart|processTermination)
	terminated, err := decode(b, false)
	if err != nil {
		t.Fatal(err)
	}
	exit, missing, err := p.normalize(terminated, time.Unix(1001, 0), random)
	if err != nil || missing != 0 || exit.Type != "process.exit" || exit.Outcome != "observed" ||
		exit.Process.EntityID != fork.Process.EntityID || exit.EventID == fork.EventID || exit.Process.PPID != nil {
		t.Fatalf("termination returned %+v, %v", exit, err)
	}
	for _, event := range []events.Event{fork, exit} {
		line, err := event.Line()
		if err != nil {
			t.Fatal(err)
		}
		if parsed, err := events.ParseLine(line); err != nil || parsed.Source != event.Source {
			t.Fatalf("lifecycle JSON returned %+v, %v", parsed, err)
		}
	}
	binary.LittleEndian.PutUint32(b[36:40], processCreation|processTermination|hasStart)
	if _, err := decode(b, false); err == nil {
		t.Fatal("conflicting process kinds accepted")
	}
	if !reconcile(KernelCounts{Hits: 4, ReservationFailures: 1, Discarded: 2, Submitted: 1}, Counts{Read: 1, Written: 1}) {
		t.Fatal("native discards did not reconcile")
	}
}

func TestStableParentAndPIDReuse(t *testing.T) {
	b := append(minimalRecord(), make([]byte, recordSize-legacyRecordSize)...)
	binary.LittleEndian.PutUint16(b[32:34], 2)
	binary.LittleEndian.PutUint16(b[34:36], recordSize)
	binary.LittleEndian.PutUint32(b[20:24], 25)
	binary.LittleEndian.PutUint32(b[36:40], hasParent|hasParentStart)
	binary.LittleEndian.PutUint64(b[248:256], 123)
	p := testProfile(true)
	entropy := bytes.NewReader(make([]byte, 32))
	first, err := decode(b, true)
	if err != nil {
		t.Fatal(err)
	}
	event, _, err := p.normalize(first, time.Unix(1000, 0), entropy)
	if err != nil || event.SchemaVersion != events.AncestryVersion || event.Process.ParentEntityID == "" ||
		*event.Process.PPID != 25 {
		t.Fatalf("stable parent was lost: %+v, %v", event, err)
	}
	if _, err := event.Line(); err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint64(b[248:256], 124)
	reused, err := decode(b, true)
	if err != nil {
		t.Fatal(err)
	}
	next, _, err := p.normalize(reused, time.Unix(1001, 0), entropy)
	if err != nil || next.Process.ParentEntityID == event.Process.ParentEntityID {
		t.Fatalf("parent PID reuse produced the same key: %+v, %v", next, err)
	}
	binary.LittleEndian.PutUint32(b[36:40], hasParentStart)
	if _, err := decode(b, true); err == nil {
		t.Fatal("parent identity without parent PID was accepted")
	}
}

func TestFileABIAndScope(t *testing.T) {
	b := make([]byte, fileRecordSize)
	binary.LittleEndian.PutUint64(b[:8], 12)
	binary.LittleEndian.PutUint64(b[8:16], 831)
	binary.LittleEndian.PutUint64(b[16:24], 39)
	binary.LittleEndian.PutUint64(b[24:32], 92)
	binary.LittleEndian.PutUint32(b[32:36], 51)
	binary.LittleEndian.PutUint32(b[36:40], 8<<20|1)
	binary.LittleEndian.PutUint16(b[40:42], 1)
	binary.LittleEndian.PutUint16(b[42:44], fileRecordSize)
	b[44], b[45] = 2, 1
	o, err := decodeFile(b, 39)
	if err != nil || o.access != 2 {
		t.Fatalf("decode %+v: %v", o, err)
	}
	p := testProfile(false)
	e, missing, err := p.normalizeFile(o, time.Unix(1000, 0), bytes.NewReader(make([]byte, 16)))
	if err != nil || missing != 0 || e.Process.EntityID == "" || e.File.Access != "read_write" ||
		*e.File.DeviceMajor != 8 || *e.File.DeviceMinor != 1 {
		t.Fatalf("normalize %+v, %d: %v", e, missing, err)
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := events.ParseLine(line); err != nil || got.File.Inode != "831" {
		t.Fatalf("roundtrip %+v: %v", got, err)
	}
	if _, err := decodeFile(b, 40); err == nil {
		t.Fatal("out-of-scope file record accepted")
	}
	b[46] = 1
	if _, err := decodeFile(b, 39); err == nil {
		t.Fatal("nonzero file padding accepted")
	}
	for _, name := range []string{".", "..", "/sys/fs/cgroup"} {
		if f, _, err := openLabCgroup(name); err == nil {
			f.Close()
			t.Fatalf("out-of-scope cgroup path accepted: %q", name)
		}
	}
}

func TestNetworkABIAndScope(t *testing.T) {
	b := make([]byte, networkRecordSize)
	binary.LittleEndian.PutUint64(b[:8], 10)
	binary.LittleEndian.PutUint64(b[8:16], 59)
	binary.LittleEndian.PutUint64(b[16:24], 91)
	binary.LittleEndian.PutUint32(b[24:28], 55)
	binary.LittleEndian.PutUint16(b[32:34], 1)
	binary.LittleEndian.PutUint16(b[34:36], networkRecordSize)
	binary.LittleEndian.PutUint16(b[36:38], unix.AF_INET6)
	binary.LittleEndian.PutUint16(b[38:40], 8443)
	b[55], b[56] = 1, 1
	o, err := decodeNetwork(b, 59)
	if err != nil || o.addr.String() != "::1" {
		t.Fatalf("decode %+v: %v", o, err)
	}
	e, missing, err := testProfile(false).normalizeNetwork(o, time.Unix(1000, 0), bytes.NewReader(make([]byte, 16)))
	if err != nil || missing != 0 || e.Process.EntityID == "" || e.Network.PeerPort != 8443 {
		t.Fatalf("normalize %+v, %d: %v", e, missing, err)
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := events.ParseLine(line); err != nil || got.Network.PeerAddress != "::1" {
		t.Fatalf("roundtrip %+v: %v", got, err)
	}
	if _, err := decodeNetwork(b, 60); err == nil {
		t.Fatal("out-of-scope connect accepted")
	}
	binary.LittleEndian.PutUint16(b[36:38], unix.AF_INET)
	if _, err := decodeNetwork(b, 59); err == nil {
		t.Fatal("IPv6 bytes in an IPv4 record accepted")
	}
}

func TestCredentialRecord(t *testing.T) {
	b := make([]byte, credentialRecordSize)
	binary.LittleEndian.PutUint64(b[8:16], 42)
	binary.LittleEndian.PutUint32(b[24:28], 51)
	binary.LittleEndian.PutUint16(b[28:30], 2)
	binary.LittleEndian.PutUint16(b[30:32], credentialRecordSize)
	binary.LittleEndian.PutUint64(b[48:56], 3)
	binary.LittleEndian.PutUint64(b[56:64], 3)
	binary.LittleEndian.PutUint32(b[104:108], 1000)
	o, err := decodeCredentials(b, 42)
	if err != nil {
		t.Fatal(err)
	}
	e, _, err := testProfile(false).normalizeCredentials(o, time.Unix(100, 0), bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	got, err := events.ParseLine(line)
	if err != nil || *got.Credentials.Before.UID != 0 || *got.Credentials.Next.UID != 1000 ||
		got.Credentials.Before.EffectiveCaps != "3" || got.Credentials.Next.EffectiveCaps != "0" {
		t.Fatalf("unexpected credential roundtrip: %+v, %v", got.Credentials, err)
	}
	if _, err := decodeCredentials(b, 43); err == nil {
		t.Fatal("accepted wrong cgroup")
	}
	e.Credentials.Before.Details = nil
	e.Credentials.Next.Details = nil
	e.SchemaVersion = events.CredentialVersion
	legacy, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := events.ParseLine(legacy); err != nil {
		t.Fatal(err)
	}
	copy(b[104:], b[32:104])
	if _, err := decodeCredentials(b, 42); err == nil {
		t.Fatal("accepted unchanged values")
	}
}

func TestMemoryRecordAndZeroProtection(t *testing.T) {
	b := make([]byte, memoryRecordSize)
	binary.LittleEndian.PutUint64(b[8:16], 9)
	binary.LittleEndian.PutUint64(b[24:32], 4096)
	binary.LittleEndian.PutUint32(b[32:36], 48)
	binary.LittleEndian.PutUint16(b[40:42], 1)
	binary.LittleEndian.PutUint16(b[42:44], memoryRecordSize)
	o, err := decodeMemory(b, 9)
	if err != nil {
		t.Fatal(err)
	}
	e, _, err := testProfile(false).normalizeMemory(o, time.Unix(100, 0), bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatal(err)
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	got, err := events.ParseLine(line)
	if err != nil || *got.Memory.RequestedProtection != 0 || got.Memory.Length != "4096" {
		t.Fatalf("invalid zero-protection roundtrip: %+v, %v", got.Memory, err)
	}
	if _, err := decodeMemory(b, 10); err == nil {
		t.Fatal("accepted wrong scope")
	}
	b[55] = 1
	if _, err := decodeMemory(b, 9); err == nil {
		t.Fatal("accepted nonzero padding")
	}
}

func TestActivityRecordVersionsAndScope(t *testing.T) {
	for _, tc := range []struct {
		kind  byte
		value uint32
		scope uint64
		typ   string
	}{
		{ipcPair, 1, 9, "ipc.socketpair"}, {utsCreated, 201, 10, "namespace.uts_create"},
		{moduleFormed, 0, 11, "kernel.module_lifecycle"}, {moduleTeardown, 0, 11, "kernel.module_lifecycle"},
	} {
		b := make([]byte, activityRecordSize)
		binary.LittleEndian.PutUint64(b[8:16], tc.scope)
		binary.LittleEndian.PutUint32(b[24:28], 123)
		binary.LittleEndian.PutUint32(b[28:32], tc.value)
		binary.LittleEndian.PutUint16(b[32:34], 1)
		binary.LittleEndian.PutUint16(b[34:36], activityRecordSize)
		b[36] = tc.kind
		if tc.kind == moduleFormed {
			copy(b[40:], "fixture_mod")
		}
		scopes := activityScopes{ipc: 9, namespace: 10, module: 11}
		o, err := decodeActivity(b, scopes)
		if err != nil {
			t.Fatal(err)
		}
		e, _, err := testProfile(false).normalizeActivity(o, time.Unix(100, 0), bytes.NewReader(make([]byte, 16)))
		if err != nil {
			t.Fatal(err)
		}
		line, err := e.Line()
		if err != nil {
			t.Fatal(err)
		}
		got, err := events.ParseLine(line)
		if err != nil || got.Type != tc.typ {
			t.Fatalf("activity type %q: %v", got.Type, err)
		}
		if _, err := decodeActivity(b, activityScopes{}); err == nil {
			t.Fatal("accepted disabled activity source")
		}
		b[37] = 1
		if _, err := decodeActivity(b, scopes); err == nil {
			t.Fatal("accepted nonzero padding")
		}
	}
}

func TestExitStatusWireCompatibility(t *testing.T) {
	p := testProfile(false)
	p.lifecycle = true
	for _, test := range []struct {
		name          string
		version       uint16
		flags, status uint32
		want          string
	}{
		{"legacy", 2, processTermination, 0, ""},
		{"normal", 3, processTermination | hasExitStatus, 0, `"termination":{"code":0}`},
		{"signal", 3, processTermination | hasExitStatus, 9, `"termination":{"signal":9}`},
		{"unavailable", 3, processTermination, 0, `"process.termination":"unavailable"`},
		{"legacy flag", 2, processTermination | hasExitStatus, 0, "invalid"},
		{"missing flag", 3, processTermination, 9, "invalid"},
		{"impossible signal", 3, processTermination | hasExitStatus, 65, "invalid"},
		{"mixed encoding", 3, processTermination | hasExitStatus, 265, "invalid"},
		{"creation", 3, processCreation | hasExitStatus, 0, "invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := make([]byte, recordSize)
			copy(b, minimalRecord())
			binary.LittleEndian.PutUint16(b[32:34], test.version)
			binary.LittleEndian.PutUint16(b[34:36], recordSize)
			binary.LittleEndian.PutUint32(b[36:40], test.flags)
			binary.LittleEndian.PutUint32(b[40:44], test.status)
			o, err := decode(b, false)
			if test.want == "invalid" {
				if err == nil {
					t.Fatal("invalid status record accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			e, _, err := p.normalize(o, time.Unix(1000, 0), bytes.NewReader(make([]byte, 16)))
			if err != nil {
				t.Fatal(err)
			}
			line, err := e.Line()
			if err != nil || !bytes.Contains(line, []byte(test.want)) {
				t.Fatalf("normalized status %q: %v", line, err)
			}
			if _, err := events.ParseLine(line); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNetworkReturnClassification(t *testing.T) {
	b := make([]byte, networkRecordSize)
	binary.LittleEndian.PutUint64(b[8:], 59)
	binary.LittleEndian.PutUint64(b[16:], 91)
	binary.LittleEndian.PutUint32(b[24:], 55)
	binary.LittleEndian.PutUint16(b[32:], 2)
	binary.LittleEndian.PutUint16(b[34:], networkRecordSize)
	binary.LittleEndian.PutUint16(b[36:], unix.AF_INET)
	binary.LittleEndian.PutUint16(b[38:], 443)
	b[40], b[43], b[56] = 127, 1, 1
	for code, want := range map[uint32]string{uint32(unix.ECONNREFUSED): "failure", uint32(unix.EINPROGRESS): "pending", uint32(unix.EALREADY): "pending", uint32(unix.EINTR): "observed"} {
		binary.LittleEndian.PutUint32(b[60:], code)
		profile := testProfile(false)
		profile.networkCgroup = 59
		if _, _, _, err := profile.decodeAndNormalize(b, time.Unix(1000, 0), bytes.NewReader(make([]byte, 16))); err == nil {
			t.Fatal("disabled result accepted")
		}
		profile.networkResults = true
		if _, _, _, err := profile.decodeAndNormalize(b, time.Unix(1000, 0), bytes.NewReader(make([]byte, 16))); err != nil {
			t.Fatal(err)
		}
		o, err := decodeNetwork(b, 59)
		if err != nil {
			t.Fatal(err)
		}
		e, _, err := testProfile(false).normalizeNetwork(o, time.Unix(1000, 0), bytes.NewReader(make([]byte, 16)))
		if err != nil {
			t.Fatal(err)
		}
		wire, err := e.Line()
		if err != nil {
			t.Fatal(err)
		}
		got, err := events.ParseLine(wire)
		if err != nil || got.Network.LinuxErrno != code || got.Outcome != want || got.Type != "network.connect_result" {
			t.Fatalf("code=%d outcome=%s err=%v", code, got.Outcome, err)
		}
		e.Outcome = "success"
		if e.Validate() == nil {
			t.Fatal("error marked successful")
		}
	}
	for _, code := range []uint32{0, 4096, 1 << 31} {
		binary.LittleEndian.PutUint32(b[60:], code)
		if _, err := decodeNetwork(b, 59); err == nil {
			t.Fatal("invalid return accepted")
		}
	}
}

func TestMinimalAncestry(t *testing.T) {
	p := testProfile(false)
	p.ancestry, p.lifecycle = true, true
	b := append(minimalRecord(), make([]byte, 8)...)
	le := binary.LittleEndian
	le.PutUint16(b[32:], 2)
	le.PutUint16(b[34:], recordSize)
	le.PutUint64(b[8:], 100)
	le.PutUint32(b[20:], 17)
	le.PutUint64(b[248:], 50)
	le.PutUint32(b[36:], hasParent|hasStart|hasParentStart)
	decodeOne := func(raw []byte) events.Event {
		t.Helper()
		e, missing, _, err := p.decodeAndNormalize(raw, time.Now(), bytes.NewReader(make([]byte, 16)))
		if err != nil || missing != 0 {
			t.Fatal(err, missing)
		}
		if _, err = e.Line(); err != nil {
			t.Fatal(err)
		}
		return e
	}
	exec := decodeOne(b)
	if exec.Process.EntityID == "" || exec.Process.ParentEntityID == "" || *exec.Process.PPID != 17 || exec.User != nil || exec.Process.Name != "" || exec.Process.ExecFilename != "" || exec.FieldStatus["process.exec_filename"] != "redacted" {
		t.Fatal(exec)
	}
	create := bytes.Clone(b)
	le.PutUint32(create[36:], hasParent|hasStart|hasParentStart|processCreation)
	child := decodeOne(create)
	if child.Process.EntityID != exec.Process.EntityID || child.Process.ParentEntityID != exec.Process.ParentEntityID {
		t.Fatal("identity mismatch")
	}
	for _, idx := range []int{24, 40, 56, 247} {
		bad := bytes.Clone(b)
		bad[idx] = 65
		if _, _, _, err := p.decodeAndNormalize(bad, time.Now(), bytes.NewReader(make([]byte, 16))); err == nil {
			t.Fatal("unexpected detail", idx)
		}
	}
	if _, _, _, err := p.decodeAndNormalize(nil, time.Now(), nil); err == nil {
		t.Fatal("empty sample")
	}
	p.ancestry = false
	if _, _, _, err := p.decodeAndNormalize(b, time.Now(), nil); err == nil {
		t.Fatal("unrequested identity")
	}
}
