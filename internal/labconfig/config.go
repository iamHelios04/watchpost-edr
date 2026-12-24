// Package labconfig verifies an operator-signed, local collector session.
package labconfig

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"helios.local/edr/internal/collector"
	"helios.local/edr/schema/events"
)

const MaxEnvelope = 8192
const domain = "HELIOS lab collector config v1\x00"

type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type Settings struct {
	TCPFlow         string `json:"tcp_flow,omitempty"`
	Evidence        string `json:"evidence,omitempty"`
	FairQueue       bool   `json:"fair_queue,omitempty"`
	Mutations       string `json:"mutations,omitempty"`
	Sockets         string `json:"sockets,omitempty"`
	Context         string `json:"context,omitempty"`
	Ancestry        bool   `json:"ancestry,omitempty"`
	Syscalls        string `json:"syscalls,omitempty"`
	Version         int    `json:"version"`
	Endpoint        string `json:"endpoint"`
	Audience        string `json:"audience"`
	Sequence        uint64 `json:"sequence"`
	NotBefore       int64  `json:"not_before"`
	Expires         int64  `json:"expires"`
	DurationSeconds int    `json:"duration_seconds"`
	RingBytes       uint32 `json:"ring_bytes"`
	QueueDepth      int    `json:"queue_depth,omitempty"`
	HealthSeconds   int    `json:"health_seconds,omitempty"`
	Details         bool   `json:"details,omitempty"`
	Lifecycle       bool   `json:"lifecycle,omitempty"`
	File            string `json:"file,omitempty"`
	FileIO          bool   `json:"file_io,omitempty"`
	NetworkResults  bool   `json:"network_results,omitempty"`
	Network         string `json:"network,omitempty"`
	Credential      string `json:"credential,omitempty"`
	Memory          string `json:"memory,omitempty"`
	IPC             string `json:"ipc,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Module          string `json:"module,omitempty"`
	NetNS           string `json:"netns,omitempty"`
	Pipe            string `json:"pipe,omitempty"`
}

func canonical(data []byte, target any) bool {
	if err := json.Unmarshal(data, target); err != nil {
		return false
	}
	encoded, err := json.Marshal(target)
	return err == nil && bytes.Equal(encoded, data)
}

func Verify(data, public []byte, endpoint, audience string, minimum uint64, now time.Time) (Settings, error) {
	var envelope Envelope
	if len(data) > MaxEnvelope || len(public) != ed25519.PublicKeySize ||
		!canonical(bytes.TrimSuffix(data, []byte("\n")), &envelope) ||
		!ed25519.Verify(public, append([]byte(domain), envelope.Payload...), envelope.Signature) {
		return Settings{}, errors.New("invalid signed configuration")
	}
	var s Settings
	if !canonical(envelope.Payload, &s) || s.Version != 1 || s.Ancestry && (!s.Lifecycle || s.Details) || !events.ValidUUID(endpoint) ||
		s.Endpoint != endpoint || s.Audience != audience || minimum == 0 || s.Sequence < minimum ||
		s.NotBefore <= 0 || s.NotBefore > now.Unix() || s.Expires <= now.Unix() ||
		s.Expires-s.NotBefore > 900 || s.FairQueue && s.QueueDepth < 2 || s.QueueDepth < 0 || s.QueueDepth > collector.MaxQueue || s.DurationSeconds < 1 || s.DurationSeconds > 120 || s.RingBytes == 0 ||
		s.Expires-now.Unix() < int64(s.DurationSeconds)+5 || s.HealthSeconds < 0 || s.HealthSeconds > 30 {
		return Settings{}, errors.New("configuration outside approved scope or lifetime")
	}
	return s, nil
}
