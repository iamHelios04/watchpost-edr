//go:build linux

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUnitHealth(t *testing.T) {
	const sample = "LoadState=loaded\nSubState=running\nActiveState=active\nMainPID=30\nResult=success\nNRestarts=2\nWatchdogTimestampMonotonic=10000001\nWatchdogUSec=5s\nActiveEnterTimestampMonotonic=9999999\n"
	const now = 15000000
	if got := assessUnit(sample, now); got.State != "running" || got.Restarts != 2 || got.AgeUS != 4999999 {
		t.Fatal(got)
	}
	for _, tc := range [][3]string{
		{"10000001", "10000000", "stale"}, {"10000001", "15000001", "unknown"}, {"9999999", "10000002", "stale"},
		{"5s", "1min", "unknown"}, {"5s", "25s", "running"}, {"running", "dead", "down"}, {"success", "watchdog", "down"},
		{"loaded", "not-found", "down"}, {"MainPID=30", "MainPID=0", "unknown"}, {"NRestarts=2\n", "", "unknown"}, {"NRestarts=2", "NRestarts=2\nNRestarts=3", "unknown"},
	} {
		if got := assessUnit(strings.Replace(sample, tc[0], tc[1], 1), now); got.State != tc[2] {
			t.Error(tc, got)
		}
	}
	var raw boundedOutput
	if _, err := raw.Write(make([]byte, 4097)); err == nil {
		t.Fatal("oversize accepted")
	}
	var output bytes.Buffer
	if checkService("../other", &output) == nil || output.String() != "{\"state\":\"unknown\"}\n" {
		t.Fatal(output.String())
	}
}
