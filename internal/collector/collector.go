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

type Health struct {
	State      string          `json:"state"`
	SessionID  string          `json:"session_id"`
	Platform   string          `json:"platform,omitempty"`
	Profiles   []string        `json:"profiles,omitempty"`
	SampledAt  string          `json:"sampled_at,omitempty"`
	Kernel     *KernelCounts   `json:"kernel,omitempty"`
	Counts     *Counts         `json:"counts,omitempty"`
	Reconciled bool            `json:"reconciled"`
	Stage      string          `json:"stage,omitempty"`
	ErrorClass string          `json:"error_class,omitempty"`
	Latency    *LatencySummary `json:"latency,omitempty"`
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
	Line     []byte
	Received time.Time
}

type Queue struct {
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
	if len(q.entries) == cap(q.entries) || len(item.Line) == 0 || len(item.Line) > events.MaxLine {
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
