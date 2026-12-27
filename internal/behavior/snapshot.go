// Package behavior compares time-separated, operator-selected endpoint snapshots.
package behavior

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strconv"
	"time"

	"helios.local/edr/internal/detection"
	"helios.local/edr/schema/events"
)

const Version = "WP-BEH-1"

type record struct {
	e    events.Event
	line []byte
	at   time.Time
	ns   uint64
}
type Dataset struct {
	tenant, endpoint string
	digest           string
	rows             []record
	byID             map[string][]byte
}

type Description struct {
	Tenant   string `json:"tenant_id"`
	Endpoint string `json:"endpoint_id"`
	Digest   string `json:"dataset_sha256"`
	Count    int    `json:"unique_events"`
}

func (d Dataset) Describe() Description {
	return Description{d.tenant, d.endpoint, d.digest, len(d.rows)}
}

func Parse(tenant, endpoint string, lines [][]byte) (Dataset, error) {
	if !events.ValidUUID(tenant) || !events.ValidUUID(endpoint) || len(lines) > detection.MaxRecords {
		return Dataset{}, errors.New("invalid snapshot scope or size")
	}
	d := Dataset{tenant: tenant, endpoint: endpoint, byID: make(map[string][]byte)}
	for _, line := range lines {
		e, err := events.ParseLine(line)
		if err != nil || e.Host.EndpointID != endpoint {
			return Dataset{}, errors.New("invalid scoped event")
		}
		if prior, ok := d.byID[e.EventID]; ok {
			if !bytes.Equal(prior, line) {
				return Dataset{}, errors.New("conflicting event ID")
			}
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, e.ObservedAt)
		if err != nil {
			return Dataset{}, err
		}
		ns, err := strconv.ParseUint(e.Time.MonotonicNS, 10, 64)
		if err != nil {
			return Dataset{}, err
		}
		// The approved digest and later rule replay must refer to the same bytes.
		line = bytes.Clone(line)
		d.byID[e.EventID] = line
		d.rows = append(d.rows, record{e, line, at, ns})
	}
	sort.Slice(d.rows, func(i, j int) bool { return d.rows[i].e.EventID < d.rows[j].e.EventID })
	h := sha256.New()
	h.Write([]byte("watchpost-dataset-v1\x00" + tenant + "\x00" + endpoint + "\x00"))
	for _, r := range d.rows {
		sum := sha256.Sum256(r.line)
		h.Write(sum[:])
	}
	d.digest = hex.EncodeToString(h.Sum(nil))
	return d, nil
}
