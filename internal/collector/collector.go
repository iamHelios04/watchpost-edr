// Package collector defines the portable contract between an agent and a sensor.
package collector

import (
	"context"
	"errors"
	"time"

	"helios.local/edr/schema/events"
)

type Output func(line []byte, deadline time.Time) error
type Reporter func(Health) error

// Sensor owns native resources until Run returns. Implementations must release
// resources on cancellation and bound their calls to Output and Reporter.
type Sensor interface {
	Run(context.Context, Output, Reporter) error
}

const HealthClockMonotonic = "linux.clock_monotonic"

type Health struct {
	State              string          `json:"state"`
	SessionID          string          `json:"session_id"`
	Platform           string          `json:"platform,omitempty"`
	Profiles           []string        `json:"profiles,omitempty"`
	HealthClock        string          `json:"health_clock,omitempty"`
	SampledMonotonicNS string          `json:"sampled_monotonic_ns,omitempty"`
	SampledAt          string          `json:"sampled_at,omitempty"`
	Kernel             *KernelCounts   `json:"kernel,omitempty"`
	Counts             *Counts         `json:"counts,omitempty"`
	Reconciled         bool            `json:"reconciled"`
	Stage              string          `json:"stage,omitempty"`
	ErrorClass         string          `json:"error_class,omitempty"`
	Latency            *LatencySummary `json:"latency,omitempty"`
}

type KernelCounts struct {
	Hits                uint64 `json:"hits"`
	ReservationFailures uint64 `json:"reservation_failures"`
	Submitted           uint64 `json:"submitted"`
	Discarded           uint64 `json:"discarded"`
}

type Counts struct {
	Read               uint64 `json:"read"`
	Invalid            uint64 `json:"invalid"`
	ProcessingFailures uint64 `json:"processing_failures"`
	WriteFailures      uint64 `json:"write_failures"`
	Written            uint64 `json:"written"`
	Abandoned          uint64 `json:"abandoned,omitempty"`
	UnavailableFields  uint64 `json:"unavailable_fields"`
	FilenameTooLong    uint64 `json:"filename_too_long"`
}

type LatencySummary struct {
	CaptureToReader        Distribution `json:"capture_to_reader"`
	ReaderToWrite          Distribution `json:"reader_to_write"`
	StartupCaptureToReader Distribution `json:"startup_capture_to_reader"`
	RunningCaptureToReader Distribution `json:"running_capture_to_reader"`
	ClockErrors            uint64       `json:"clock_errors"`
}

type Distribution struct {
	Samples       uint64 `json:"samples"`
	MedianUpperNS uint64 `json:"median_upper_ns"`
	P95UpperNS    uint64 `json:"p95_upper_ns"`
	MaxNS         uint64 `json:"max_ns"`
}

const MaxQueue = 64

type Entry struct {
	PID      uint32
	Line     []byte
	Received time.Time
}

type Queue struct {
	fair    bool
	entries []Entry
}

// NewQueue bounds the retained bytes by depth times the wire line limit.
func NewQueue(depth int) (*Queue, error) {
	if depth < 1 || depth > MaxQueue {
		return nil, errors.New("invalid output queue depth")
	}
	return &Queue{entries: make([]Entry, 0, depth)}, nil
}

func (q *Queue) Add(item Entry) error {
	if q.fair && item.PID == 0 || len(q.entries) == cap(q.entries) || len(item.Line) == 0 || len(item.Line) > events.MaxLine {
		return errors.New("output queue full or invalid event length")
	}
	// The caller transfers ownership of the encoded record.
	q.entries = append(q.entries, item)
	return nil
}

func (q *Queue) Len() int   { return len(q.entries) }
func (q *Queue) Full() bool { return len(q.entries) == cap(q.entries) }
func (q *Queue) Reset()     { clear(q.entries); q.entries = q.entries[:0] }

func (q *Queue) Oldest() time.Time {
	if len(q.entries) == 0 {
		return time.Time{}
	}
	return q.entries[0].Received
}

func (q *Queue) Drain(write func(Entry) error) (int, error) {
	if q.fair {
		return q.drainFair(write)
	}
	for i, item := range q.entries {
		if err := write(item); err != nil {
			remaining := len(q.entries) - i - 1
			q.Reset()
			return remaining, err
		}
	}
	q.Reset()
	return 0, nil
}

// NewFairQueue preserves per-PID order within a bounded batch. PID is a
// scheduling hint only. Process identity always comes from the event.
func NewFairQueue(depth int) (*Queue, error) {
	if depth < 2 {
		return nil, errors.New("fair delivery requires at least two slots")
	}
	q, err := NewQueue(depth)
	if err != nil {
		return nil, err
	}
	q.fair = true
	return q, nil
}

// drainFair makes one FIFO chain per process and visits each nonempty
// chain once per round. All scheduling state expires with the batch.
func (q *Queue) drainFair(write func(Entry) error) (int, error) {
	var heads, tails, next [MaxQueue]int
	lanes := make(map[uint32]int, len(q.entries))
	n := 0
	for idx, e := range q.entries {
		lane, ok := lanes[e.PID]
		if !ok {
			lane = n
			n++
			lanes[e.PID] = lane
			heads[lane] = idx + 1
		} else {
			next[tails[lane]-1] = idx + 1
		}
		tails[lane] = idx + 1
	}
	remaining := len(q.entries)
	defer q.Reset()
	for n > 0 {
		active := 0
		for _, head := range heads[:n] {
			remaining--
			if err := write(q.entries[head-1]); err != nil {
				return remaining, err
			}
			if forward := next[head-1]; forward != 0 {
				heads[active] = forward
				active++
			}
		}
		n = active
	}
	return 0, nil
}
