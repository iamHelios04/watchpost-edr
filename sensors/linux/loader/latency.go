//go:build linux && amd64

package loader

import (
	"math/bits"

	"golang.org/x/sys/unix"
)

type histogram struct {
	counts       [64]uint64
	samples, max uint64
}

type latencyStats struct {
	captureToReader histogram
	readerToWrite   histogram
	clockErrors     uint64
}

type latencySummary struct {
	CaptureToReader distribution `json:"capture_to_reader"`
	ReaderToWrite   distribution `json:"reader_to_write"`
	ClockErrors     uint64       `json:"clock_errors"`
}

type distribution struct {
	Samples       uint64 `json:"samples"`
	MedianUpperNS uint64 `json:"median_upper_ns"`
	P95UpperNS    uint64 `json:"p95_upper_ns"`
	MaxNS         uint64 `json:"max_ns"`
}

func (h *histogram) record(ns uint64) {
	h.counts[bits.Len64(ns|1)-1]++
	h.samples++
	h.max = max(h.max, ns)
}

func (h *histogram) percentile(rank uint64) uint64 {
	var seen uint64
	for i, count := range h.counts {
		seen += count
		if seen >= rank {
			return min((uint64(2)<<i)-1, h.max)
		}
	}
	return 0
}

func (h *histogram) summary() distribution {
	if h.samples == 0 {
		return distribution{}
	}
	return distribution{h.samples, h.percentile((h.samples + 1) / 2), h.percentile(h.samples - h.samples/20), h.max}
}

func (l *latencyStats) recordCapture(capture uint64, receipt unix.Timespec, clockErr error) {
	if clockErr != nil || receipt.Sec < 0 || uint64(receipt.Nano()) < capture {
		l.clockErrors++
		return
	}
	l.captureToReader.record(uint64(receipt.Nano()) - capture)
}
