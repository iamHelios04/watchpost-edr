package supervisor

import (
	"errors"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/collector"
)

// The signed collector and launcher run in the same Linux time namespace.
func heartbeatMonotonicNS() (int64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return ts.Nano(), nil
}

type heartbeatSamples struct {
	clock       string
	lastWall    time.Time
	lastMono    int64
	resumedWall time.Time
	resumedMono int64
}

func (s *heartbeatSamples) resume(now time.Time, monotonic func() (int64, error)) error {
	if s.clock == collector.HealthClockMonotonic {
		ns, err := monotonic()
		if err != nil {
			return err
		}
		s.resumedMono = ns
	}
	s.resumedWall = now
	return nil
}

// remaining gives the time left in the heartbeat budget measured from the
// actual sample. Queued, duplicate and out-of-order samples buy no extra time.
func (s *heartbeatSamples) remaining(h collector.Health, now time.Time, monotonic func() (int64, error)) (time.Duration, error) {
	if h.HealthClock != s.clock {
		return 0, errors.New("collector health clock changed")
	}
	wall, err := time.Parse(time.RFC3339Nano, h.SampledAt)
	if err != nil {
		return 0, errors.New("invalid heartbeat timestamp")
	}
	if s.clock == collector.HealthClockMonotonic {
		ns, err := strconv.ParseInt(h.SampledMonotonicNS, 10, 64)
		if err != nil || ns <= 0 || strconv.FormatInt(ns, 10) != h.SampledMonotonicNS {
			return 0, errors.New("invalid monotonic heartbeat sample")
		}
		at, err := monotonic()
		if err != nil {
			return 0, err
		}
		if ns > at {
			return 0, errors.New("heartbeat sample is ahead of the monotonic clock")
		}
		remaining := heartbeatTimeout - time.Duration(at-ns)
		if remaining <= 0 || ns <= s.lastMono || ns < s.resumedMono {
			return 0, nil
		}
		s.lastMono = ns
		s.resumedMono = 0
		s.resumedWall = time.Time{}
		return remaining, nil
	}
	if h.SampledMonotonicNS != "" {
		return 0, errors.New("collector sent an unannounced health clock")
	}
	remaining := heartbeatTimeout - now.Sub(wall)
	if wall.After(now) || remaining <= 0 || !wall.After(s.lastWall) || wall.Before(s.resumedWall) {
		return 0, nil
	}
	s.lastWall = wall
	s.resumedWall = time.Time{}
	return remaining, nil
}

type schedulingSample struct {
	previous time.Time
	last     time.Time
}

type schedulingWitness struct {
	sample atomic.Pointer[schedulingSample]
}

func (w *schedulingWitness) overlaps(deadline, now time.Time) bool {
	if w == nil {
		return false
	}
	sample := w.sample.Load()
	if sample == nil {
		return false
	}
	// The supervisor can handle its expired timer before the witness gets its
	// first turn after scheduling resumes. Consider that interval as well.
	return schedulingGap(sample.previous, sample.last, deadline) ||
		schedulingGap(sample.last, now, deadline)
}

func schedulingGap(start, end, deadline time.Time) bool {
	return !start.IsZero() && !start.After(deadline) && !end.Before(deadline) &&
		end.Sub(start) >= minimumPauseOverrun
}

func watchScheduling() (*schedulingWitness, func()) {
	w := new(schedulingWitness)
	start := time.Now()
	w.sample.Store(&schedulingSample{last: start})
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		previous := start
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				now := time.Now()
				w.sample.Store(&schedulingSample{previous: previous, last: now})
				previous = now
			}
		}
	}()
	return w, func() { close(stop); <-done }
}
