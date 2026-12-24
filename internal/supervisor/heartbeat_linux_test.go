package supervisor

import (
	"strconv"
	"testing"
	"time"

	"helios.local/edr/internal/collector"
)

func TestHeartbeatDeadlineUsesSampleAgeAndRejectsReplay(t *testing.T) {
	const second = int64(time.Second)
	wall := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	var nowNS int64 = 8 * second
	clock := func() (int64, error) { return nowNS, nil }
	samples := heartbeatSamples{clock: collector.HealthClockMonotonic}
	remaining := func(sample int64, wallStamp time.Time) (time.Duration, error) {
		t.Helper()
		return samples.remaining(collector.Health{HealthClock: collector.HealthClockMonotonic,
			SampledMonotonicNS: strconv.FormatInt(sample, 10), SampledAt: wallStamp.Format(time.RFC3339Nano)}, wall, clock)
	}
	if got, err := remaining(6*second, wall); err != nil || got != time.Second {
		t.Fatalf("two-second-old sample left %v: %v", got, err)
	}
	for _, sample := range []int64{6 * second, 5 * second, 5*second + 1} {
		if got, err := remaining(sample, wall); err != nil || got != 0 {
			t.Fatalf("sample %d extended deadline by %v: %v", sample, got, err)
		}
	}
	if _, err := remaining(nowNS+1, wall); err == nil {
		t.Fatal("future monotonic sample accepted")
	}
	if err := samples.resume(wall, clock); err != nil {
		t.Fatal(err)
	}
	nowNS += second
	if got, err := remaining(nowNS-second-1, wall); err != nil || got != 0 || samples.resumedWall.IsZero() {
		t.Fatalf("pre-resume buffered sample cleared the gap: %v, %v", got, err)
	}
	if got, err := remaining(nowNS, wall.Add(-time.Hour)); err != nil || got != heartbeatTimeout || !samples.resumedWall.IsZero() {
		t.Fatalf("fresh monotonic sample after wall rollback left %v: %v", got, err)
	}
	if _, err := samples.remaining(collector.Health{SampledAt: wall.Format(time.RFC3339Nano)}, wall, clock); err == nil {
		t.Fatal("runtime heartbeat switched to the legacy clock")
	}
}

func TestLegacyHeartbeatRequiresFreshSampleAcrossRecovery(t *testing.T) {
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	state := heartbeatSamples{}
	if err := state.resume(now.Add(-time.Second), nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ age, want time.Duration }{
		{2 * time.Second, 0}, {4 * time.Second, 0}, {-time.Nanosecond, 0},
		{time.Second, 2 * time.Second}, {time.Second, 0},
	} {
		h := collector.Health{SampledAt: now.Add(-tc.age).Format(time.RFC3339Nano)}
		if got, err := state.remaining(h, now, nil); err != nil || got != tc.want {
			t.Fatalf("age %v left %v, want %v: %v", tc.age, got, tc.want, err)
		}
	}
}

func TestScheduleEvidenceMustOverlapTheMissedDeadline(t *testing.T) {
	at := time.Now()
	due := at.Add(3 * time.Second)
	w := new(schedulingWitness)
	w.sample.Store(&schedulingSample{previous: at.Add(200 * time.Millisecond), last: at.Add(500 * time.Millisecond)})
	next := at.Add(3500 * time.Millisecond)
	if !w.overlaps(due, next) {
		t.Fatal("supervisor resumed before sampler without recognizing the shared gap")
	}
	w.sample.Store(&schedulingSample{previous: at.Add(500 * time.Millisecond), last: next})
	if !w.overlaps(due, next.Add(time.Millisecond)) {
		t.Fatal("completed scheduler gap not recognized")
	}
	if w.overlaps(due.Add(2*time.Second), next.Add(1*time.Second)) {
		t.Fatal("earlier sample recognized for deadline outside the gap")
	}
	w.sample.Store(&schedulingSample{previous: due.Add(-250 * time.Millisecond), last: due.Add(10 * time.Millisecond)})
	if w.overlaps(due, due.Add(30*time.Millisecond)) {
		t.Fatal("regular supervisor sampling masked a missing collector heartbeat")
	}
}
