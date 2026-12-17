//go:build linux && amd64

package loader

import (
	"helios.local/edr/internal/collector"

	"golang.org/x/sys/unix"
)

type latencyStats struct {
	captureToReader  collector.Histogram
	readerToWrite    collector.Histogram
	clockErrors      uint64
	readyAt          uint64
	startup, running collector.Histogram
}

type latencySummary = collector.LatencySummary
type distribution = collector.Distribution

func (l *latencyStats) recordCapture(capture uint64, receipt unix.Timespec, clockErr error) {
	if clockErr != nil || receipt.Sec < 0 || uint64(receipt.Nano()) < capture {
		l.clockErrors++
		return
	}
	delta := uint64(receipt.Nano()) - capture
	l.captureToReader.Record(delta)
	if l.readyAt == 0 {
		return
	}
	if capture < l.readyAt {
		l.startup.Record(delta)
	} else {
		l.running.Record(delta)
	}
}
