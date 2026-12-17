package collector

import "math/bits"

// Histogram tracks nanosecond observations with constant space and no allocation.
// Its owner serializes updates and reads.
type Histogram struct {
	counts       [64]uint64
	samples, max uint64
}

func (h *Histogram) Record(ns uint64) {
	h.counts[bits.Len64(ns|1)-1]++
	h.samples++
	h.max = max(h.max, ns)
}

func (h *Histogram) percentile(rank uint64) uint64 {
	var seen uint64
	for i, count := range h.counts {
		seen += count
		if seen >= rank {
			return min((uint64(2)<<i)-1, h.max)
		}
	}
	return 0
}

func (h *Histogram) Summary() Distribution {
	if h.samples == 0 {
		return Distribution{}
	}
	return Distribution{Samples: h.samples, MedianUpperNS: h.percentile((h.samples + 1) / 2), P95UpperNS: h.percentile(h.samples - h.samples/20), MaxNS: h.max}
}
