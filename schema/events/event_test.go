package events

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
)

func fixture() Event {
	return Event{
		SchemaVersion: Version, EventID: "22222222-2222-4222-8222-222222222222",
		SessionID: "33333333-3333-4333-8333-333333333333",
		Category:  "process", Type: "process.exec", Action: "exec", Outcome: "success",
		Source: ExecSource, SensorVersion: "fixture", ObservedAt: "2026-12-15T00:00:00Z",
		Time:       CaptureTime{"14757395258967641293", "CLOCK_MONOTONIC", "monotonic_only"},
		Host:       Host{"linux", "amd64", "11111111-1111-4111-8111-111111111111"},
		Process:    Process{PID: 123},
		Extensions: Extensions{Linux: Linux{Version: "1", PIDScope: "initial_pid_namespace"}},
		FieldStatus: map[string]string{
			"process.ppid": "unsupported", "process.entity_id": "redacted", "process.name": "redacted",
			"process.exec_filename": "redacted", "user.uid": "redacted", "user.gid": "redacted",
		},
	}
}

func TestEventWire(t *testing.T) {
	e := fixture()
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseLine(line)
	if err != nil || got.EventID != e.EventID || got.Time != e.Time {
		t.Fatalf("round trip returned %v, %v", got, err)
	}
	if got, err := ParseLine(bytes.ReplaceAll(bytes.ReplaceAll(line, []byte(`"schema_version":"0.2"`),
		[]byte(`"schema_version":"0.1"`)), []byte(`"process.entity_id":"redacted",`), nil)); err != nil || got.Process.EntityID != "" {
		t.Fatalf("old event returned %v, %v", got, err)
	}
	for _, tc := range []struct{ name, before, after string }{
		{"duplicate", `"pid":123`, `"pid":123,"p\u0069d":123`},
		{"case alias", `"pid":123`, `"PID":123`},
		{"overflow", `"pid":123`, `"pid":18446744073709551616`},
		{"non-integer", `"pid":123`, `"pid":1.23e2`},
		{"unknown closed value", `"outcome":"success"`, `"outcome":"denied"`},
		{"incompatible major", `"schema_version":"0.2"`, `"schema_version":"1.0"`},
		{"invalid extension", `"pid_scope":"initial_pid_namespace"`, `"pid_scope":"unknown"`},
		{"invalid surrogate", `"sensor_version":"fixture"`, `"sensor_version":"\ud800"`},
		{"control", `"sensor_version":"fixture"`, `"sensor_version":"\u001b"`},
		{"status contradiction", `"pid":123`, `"pid":123,"ppid":1`},
		{"unbounded addition", `"pid":123`, `"pid":123,"extra":"` + strings.Repeat("a", 257) + `"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := bytes.Replace(line, []byte(tc.before), []byte(tc.after), 1)
			if bytes.Equal(bad, line) {
				t.Fatal("test did not mutate the fixture")
			}
			if _, err := ParseLine(bad); err == nil {
				t.Fatal("invalid event accepted")
			}
		})
	}
	future := bytes.Replace(line, []byte(`"schema_version":"0.2"`), []byte(`"schema_version":"0.3","optional":true`), 1)
	if got, err := ParseLine(future); err != nil || got.EventID != e.EventID {
		t.Fatalf("additive read returned %v, %v", got, err)
	}
}

func TestRootCredentialsAndEntropyFailure(t *testing.T) {
	e := fixture()
	var zero uint32
	e.User = &User{&zero, &zero}
	e.Extensions.Linux.UserScope = "initial_user_namespace_real"
	delete(e.FieldStatus, "user.uid")
	delete(e.FieldStatus, "user.gid")
	b, err := e.Line()
	if err != nil || !bytes.Contains(b, []byte(`"uid":0,"gid":0`)) {
		t.Fatalf("missing root credentials: %v", err)
	}
	failure := errors.New("entropy failure")
	if _, err := NewUUID(failReader{failure}); !errors.Is(err, failure) {
		t.Fatalf("entropy error = %v", err)
	}
}

type failReader struct{ err error }

func (r failReader) Read([]byte) (int, error) { return 0, r.err }

func TestUnicodeAndAdditiveObjectLimits(t *testing.T) {
	b, err := fixture().Line()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`"a\ufffdb"`, `"a�b"`, `"a\ud83d\ude00b"`, `"a\\udc00b"`} {
		extended := bytes.Replace(b, []byte(`"sensor_version":"fixture"`), []byte(`"sensor_version":`+text), 1)
		if _, err := ParseLine(extended); err != nil {
			t.Fatalf("valid JSON string %s was rejected: %v", text, err)
		}
	}
	for _, replacement := range []string{
		`"pid":123,"extra":{"x":1,"\u0078":2}`,
		`"pid":123,"extra":{"x":{"y":{"z":{"a":{"b":{"c":{"d":true}}}}}}}`,
		`"pid":123,"extra":[1]`,
		`"pid":123,"extra":null`,
		`"pid":123,"proceſs":{}`,
	} {
		extended := bytes.Replace(b, []byte(`"pid":123`), []byte(replacement), 1)
		if _, err := ParseLine(extended); err == nil {
			t.Fatalf("invalid additive field accepted: %s", replacement)
		}
	}
}

func TestRequiredFieldCannotHaveUnavailableStatus(t *testing.T) {
	e := fixture()
	e.FieldStatus["process.pid"] = "unavailable"
	if _, err := e.Line(); err == nil {
		t.Fatal("encoded an unavailable required field")
	}
	e = fixture()
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	line = bytes.Replace(line, []byte(`"field_status":{`), []byte(`"field_status":{"process.pid":"unavailable",`), 1)
	if _, err := ParseLine(line); err == nil {
		t.Fatal("read an unavailable required field")
	}
}

func FuzzEventDecoder(f *testing.F) {
	line, err := fixture().Line()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(line)
	f.Add(bytes.Replace(line, []byte(`"schema_version":"0.2"`), []byte(`"schema_version":"0.3","optional":true`), 1))
	f.Add(bytes.Replace(line, []byte(`"pid":123`), []byte(`"pid":123,"p\u0069d":456`), 1))
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, input []byte) {
		_, _ = checkedEventRoundTrip(t, input)
	})
}

func checkedEventRoundTrip(t *testing.T, input []byte) (Event, error) {
	t.Helper()
	event, err := ParseLine(input)
	if err != nil {
		return Event{}, err
	}
	if err := event.Validate(); err != nil {
		t.Fatal("decoder accepted invalid normalized fields")
	}
	wire, err := event.Line()
	if err != nil {
		return event, nil // Escaping during encoding can exceed the wire budget.
	}
	decoded, err := ParseLine(wire)
	if err != nil || decoded.EventID != event.EventID || decoded.SessionID != event.SessionID ||
		decoded.Host.EndpointID != event.Host.EndpointID || decoded.Type != event.Type {
		t.Fatalf("normalized event changed or could not be decoded: %v", err)
	}
	return event, nil
}

func TestEventDecoderMutations(t *testing.T) {
	seed, err := fixture().Line()
	if err != nil {
		t.Fatal(err)
	}
	random := rand.New(rand.NewPCG(4, 209))
	var accepted, rejected int
	for i := 0; i < 4096; i++ {
		line := bytes.Clone(seed)
		offset := random.IntN(len(line) - 1)
		switch i % 4 {
		case 0:
			line[offset] = byte(random.Uint32())
		case 1:
			line = append(line[:offset], line[offset+1:]...)
		case 2:
			line = append(line[:offset], '\n')
		case 3:
			line = bytes.Replace(line, []byte(`"pid":123`), fmt.Appendf(nil, `"pid":%d`, random.Uint32()), 1)
		}
		if _, err := checkedEventRoundTrip(t, line); err != nil {
			rejected++
		} else {
			accepted++
		}
	}
	if accepted == 0 || rejected == 0 {
		t.Fatalf("mutation corpus missed accepted or rejected inputs: %d accepted, %d rejected", accepted, rejected)
	}
	t.Logf("mutation corpus: %d accepted, %d rejected", accepted, rejected)
}
