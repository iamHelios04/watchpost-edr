//go:build linux

package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
