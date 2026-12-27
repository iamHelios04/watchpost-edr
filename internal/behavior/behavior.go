package behavior

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"path"
	"sort"
	"strings"
	"time"

	"helios.local/edr/internal/detection"
)

const (
	execPath  = "exec_path"
	service   = "network_service"
	fanout    = "destination_fanout"
	minDays   = 3
	minEvents = 24
	maxAge    = 30 * 24 * time.Hour
)

type Profile struct {
	BaselineEvents    int            `json:"baseline_observations"`
	BaselineDays      int            `json:"baseline_active_utc_days"`
	Scored            int            `json:"scored"`
	Unusual           int            `json:"unusual"`
	Abstained         int            `json:"abstained"`
	AbstentionReasons map[string]int `json:"abstention_reasons,omitempty"`
	ReviewDrift       bool           `json:"review_possible_drift"`
}
type Finding struct {
	ID        string   `json:"finding_id"`
	Model     string   `json:"model"`
	Session   string   `json:"session_id"`
	Trigger   string   `json:"trigger_event_id"`
	Evidence  []string `json:"evidence_ids"`
	Observed  int      `json:"observed"`
	Threshold int      `json:"threshold"`
	Reason    string   `json:"reason"`
}
type Report struct {
	Version     string              `json:"model_version"`
	Baseline    Description         `json:"baseline"`
	Current     Description         `json:"current"`
	Overlap     int                 `json:"baseline_records_excluded"`
	MissingPath int                 `json:"execs_without_usable_path"`
	Evaluated   []string            `json:"holdout_ids"`
	Profiles    map[string]*Profile `json:"profiles"`
	Findings    []Finding           `json:"behavior_findings"`
	Rules       detection.Report    `json:"layer3_holdout"`
}

type category struct {
	days   map[string]bool
	values map[string]map[string]bool
	latest time.Time
}

func feature(r record) (kind, value, address string) {
	switch r.e.Type {
	case "process.exec":
		f := r.e.Process.ExecFilename
		if path.IsAbs(f) && path.Clean(f) == f {
			return execPath, f, ""
		}
	case "network.connect":
		ip, err := netip.ParseAddr(r.e.Network.PeerAddress)
		if err == nil {
			ip = ip.Unmap()
			return service, netip.AddrPortFrom(ip, r.e.Network.PeerPort).String(), ip.String()
		}
	}
	return "", "", ""
}

type bucket struct {
	session string
	minute  uint64
}
type window struct {
	first  map[string]record
	latest time.Time
}
type windows map[bucket]*window

func earlier(a, b record) bool { return a.ns < b.ns || a.ns == b.ns && a.e.EventID < b.e.EventID }
func (w windows) add(r record, ip string) {
	k := bucket{r.e.SessionID, r.ns / uint64(time.Minute)}
	g := w[k]
	if g == nil {
		g = &window{map[string]record{}, r.at}
		w[k] = g
	}
	if prev, ok := g.first[ip]; !ok || earlier(r, prev) {
		g.first[ip] = r
	}
	if r.at.After(g.latest) {
		g.latest = r.at
	}
}
func median(v []int) int { sort.Ints(v); return v[len(v)/2] }
func fanoutLimit(w windows) int {
	peaks := map[string]int{}
	for _, g := range w {
		day := g.latest.UTC().Format(time.DateOnly)
		peaks[day] = max(peaks[day], len(g.first))
	}
	if len(peaks) < minDays {
		return 0
	}
	var values []int
	for _, v := range peaks {
		values = append(values, v)
	}
	m := median(values)
	for i, v := range values {
		values[i] = max(v-m, m-v)
	}
	return m + max(3, 3*median(values))
}
func (r *Report) add(model string, trigger record, ids []string, observed, threshold int, reason string) {
	parts := []string{Version, r.Baseline.Digest, model, trigger.e.SessionID, trigger.e.EventID}
	h := sha256.Sum256([]byte(strings.Join(append(parts, ids...), "\x00")))
	r.Findings = append(r.Findings, Finding{hex.EncodeToString(h[:]), model, trigger.e.SessionID, trigger.e.EventID, ids, observed, threshold, reason})
	r.Profiles[model].Unusual++
}
func abstention(c *category, p *Profile, at time.Time) string {
	if p.BaselineEvents < minEvents || len(c.days) < minDays {
		return "insufficient_history"
	}
	if at.Sub(c.latest) > maxAge {
		return "stale_history"
	}
	return ""
}

func (p *Profile) abstain(reason string) {
	if p.AbstentionReasons == nil {
		p.AbstentionReasons = make(map[string]int)
	}
	p.AbstentionReasons[reason]++
	p.Abstained++
}

func Compare(base, current Dataset, approved string) (Report, error) {
	if base.digest == "" || approved != base.digest || current.tenant != base.tenant || current.endpoint != base.endpoint || len(base.rows) == 0 {
		return Report{}, errors.New("baseline approval or scope mismatch")
	}
	out := Report{Version: Version, Baseline: base.Describe(), Current: current.Describe(), Profiles: map[string]*Profile{execPath: {}, service: {}, fanout: {}}, Findings: []Finding{}, Evaluated: []string{}}
	categories := map[string]*category{}
	for _, k := range []string{execPath, service} {
		categories[k] = &category{days: map[string]bool{}, values: map[string]map[string]bool{}}
	}
	var cutoff time.Time
	sessionMax := map[string]uint64{}
	history, observed := windows{}, windows{}
	for _, r := range base.rows {
		if r.at.After(cutoff) {
			cutoff = r.at
		}
		sessionMax[r.e.SessionID] = max(sessionMax[r.e.SessionID], r.ns)
	}
	// Keep old evidence in the approved digest and overlap check, but do
	// not learn a long-retired workload as current reference behavior.
	for _, r := range base.rows {
		if cutoff.Sub(r.at) > maxAge {
			continue
		}
		k, v, ip := feature(r)
		if k == "" {
			continue
		}
		day := r.at.UTC().Format(time.DateOnly)
		c := categories[k]
		c.days[day] = true
		if c.values[v] == nil {
			c.values[v] = map[string]bool{}
		}
		c.values[v][day] = true
		if r.at.After(c.latest) {
			c.latest = r.at
		}
		out.Profiles[k].BaselineEvents++
		if ip != "" {
			history.add(r, ip)
		}
	}
	for k, c := range categories {
		out.Profiles[k].BaselineDays = len(c.days)
	}
	pf := out.Profiles[fanout]
	pf.BaselineEvents = len(history)
	peakDays := map[string]bool{}
	for _, g := range history {
		peakDays[g.latest.UTC().Format(time.DateOnly)] = true
	}
	pf.BaselineDays = len(peakDays)
	limit := fanoutLimit(history)
	var holdout [][]byte
	for _, r := range current.rows {
		if prev, ok := base.byID[r.e.EventID]; ok {
			if !bytes.Equal(prev, r.line) {
				return Report{}, errors.New("baseline event changed")
			}
			out.Overlap++
			continue
		}
		last, shared := sessionMax[r.e.SessionID]
		if !r.at.After(cutoff) || shared && r.ns <= last {
			return Report{}, errors.New("holdout must follow reference history")
		}
		holdout = append(holdout, r.line)
		out.Evaluated = append(out.Evaluated, r.e.EventID)
		k, v, ip := feature(r)
		if k == "" {
			if r.e.Type == "process.exec" {
				out.MissingPath++
			}
			continue
		}
		p, c := out.Profiles[k], categories[k]
		if ip != "" {
			observed.add(r, ip)
		}
		if reason := abstention(c, p, r.at); reason != "" {
			p.abstain(reason)
			continue
		}
		p.Scored++
		if support := len(c.values[v]); support < 2 {
			out.add(k, r, []string{r.e.EventID}, support, 2, "observed on fewer than two reference UTC days")
		}
	}
	for key, g := range observed {
		// A split minute would mix history with evaluation. Abstain on that bucket.
		reason := abstention(categories[service], out.Profiles[service], g.latest)
		if history[key] != nil {
			reason = "split_window"
		} else if limit == 0 && reason == "" {
			reason = "insufficient_windows"
		}
		if reason != "" {
			pf.abstain(reason)
			continue
		}
		pf.Scored++
		if len(g.first) <= limit {
			continue
		}
		witnesses := make([]record, 0, len(g.first))
		for _, r := range g.first {
			witnesses = append(witnesses, r)
		}
		sort.Slice(witnesses, func(i, j int) bool { return earlier(witnesses[i], witnesses[j]) })
		var ids []string
		for _, r := range witnesses {
			ids = append(ids, r.e.EventID)
		}
		out.add(fanout, witnesses[limit], ids, len(ids), limit, "distinct peer IP count exceeded the reference daily-peak threshold in a session minute")
	}
	for _, p := range out.Profiles {
		p.ReviewDrift = p.Scored >= 20 && p.Unusual*4 >= p.Scored
	}
	sort.Slice(out.Findings, func(i, j int) bool { return out.Findings[i].ID < out.Findings[j].ID })
	var err error
	out.Rules, err = detection.Evaluate(base.tenant, base.endpoint, holdout)
	if err != nil {
		return Report{}, err
	}
	return out, nil
}
