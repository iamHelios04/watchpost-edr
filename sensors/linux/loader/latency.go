//go:build linux && amd64

package loader

import (
	"math/bits"

	"helios.local/edr/internal/collector"

	"golang.org/x/sys/unix"
)

type histogram struct {
	counts       [64]uint64
	samples, max uint64
}

type latencyStats struct {
	captureToReader  histogram
	readerToWrite    histogram
	clockErrors      uint64
	readyAt          uint64
	startup, running histogram
}

type latencySummary = collector.LatencySummary
type distribution = collector.Distribution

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
	return distribution{Samples: h.samples, MedianUpperNS: h.percentile((h.samples + 1) / 2), P95UpperNS: h.percentile(h.samples - h.samples/20), MaxNS: h.max}
}

func (l *latencyStats) recordCapture(capture uint64, receipt unix.Timespec, clockErr error) {
	if clockErr != nil || receipt.Sec < 0 || uint64(receipt.Nano()) < capture {
		l.clockErrors++
		return
	}
	delta := uint64(receipt.Nano()) - capture
	l.captureToReader.record(delta)
	if l.readyAt == 0 {
		return
	}
	if capture < l.readyAt {
		l.startup.record(delta)
	} else {
		l.running.record(delta)
	}
}
