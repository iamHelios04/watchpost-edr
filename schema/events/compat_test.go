package events

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestIndependentWireFixtures(t *testing.T) {
	for _, tc := range []struct {
		name, version, kind string
	}{
		{"legacy-exec", "0.1", "process.exec"},
		{"additive-exec", "0.99", "process.exec"},
		{"legacy-udp", "0.17", "network.socket"},
		{"group-prefix", "0.18", "process.group_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := os.ReadFile(filepath.Join("testdata", "compat", tc.name+".ndjson"))
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseLine(wire)
			if err != nil {
				t.Fatal(err)
			}
			if got.SchemaVersion != tc.version || got.Type != tc.kind ||
				got.Process.PID != 42 || got.Time.MonotonicNS != "9223372036854775808" {
				t.Fatal("wire semantics changed")
			}
			if tc.name != "group-prefix" {
				return
			}
			group := got.Evidence.Groups
			if *group.Count != 6 || !group.Truncated || !slices.Equal(group.IDs, []uint32{0, 100, 101, 4294967294}) {
				t.Fatal("truncated group prefix changed")
			}
			encoded, err := got.Line()
			if err != nil {
				t.Fatal(err)
			}
			if again, err := ParseLine(encoded); err != nil || !slices.Equal(again.Evidence.Groups.IDs, group.IDs) {
				t.Fatal("encoded group event cannot be replayed", err)
			}
		})
	}
}

func TestGroupPrefixOnlyAllowsBoundedUnsignedArrays(t *testing.T) {
	wire, err := os.ReadFile(filepath.Join("testdata", "compat", "group-prefix.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	good := []byte(`[0,100,101,4294967294]`)
	for _, invalid := range []string{
		`[0,100,101,4294967296]`, `[0,100,101,-1]`, `[0,100,101,1e2]`, `[0,100,101,null]`,
		`[0,100,[101],4]`, `[0,100,101,4,5]`, `[0,100,101]`, `null`,
	} {
		if _, err := ParseLine(bytes.Replace(wire, good, []byte(invalid), 1)); err == nil {
			t.Fatalf("accepted invalid group prefix %s", invalid)
		}
	}
	for _, invalid := range [][]byte{
		bytes.Replace(wire, []byte(`"evidence":`), []byte(`"shadow":`), 1),
		bytes.Replace(wire, []byte(`"process":{"pid":42}`), []byte(`"process":{"pid":42,"unknown":[]}`), 1),
		bytes.Replace(wire, []byte(`"target_groups":`), []byte(`"other":`), 1),
	} {
		if _, err := ParseLine(invalid); err == nil {
			t.Fatal("accepted an array outside of the registered group field")
		}
	}
	empty := bytes.ReplaceAll(bytes.Replace(wire, good, []byte(`[]`), 1), []byte(`"count":6`), []byte(`"count":0`))
	empty = bytes.Replace(empty, []byte(`"truncated":true`), []byte(`"truncated":false`), 1)
	if e, err := ParseLine(empty); err != nil || e.Evidence.Groups.IDs == nil || len(e.Evidence.Groups.IDs) != 0 {
		t.Fatal("zero groups did not remain an explicit empty prefix", err)
	}
}
