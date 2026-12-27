// Package transport implements the authenticated lab delivery protocol.
package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"helios.local/edr/schema/events"
)

// ErrRejected is a permanent protocol refusal for the current event. Keep the
// encrypted record for operator inspection rather than discarding it.
var ErrRejected = errors.New("peer rejected event")

type Sender interface {
	Send(context.Context, []byte) error
}

type Ack struct {
	EventID string `json:"event_id"`
	SHA256  string `json:"sha256"`
}

type Client struct {
	authorize func(time.Time) error
	client    *http.Client
	target    string
}

func NewLoopbackClient(target string, identity *tls.Config) (*Client, error) {
	return newLoopbackClient(target, identity, nil)
}

func newLoopbackClient(target string, identity *tls.Config, verify func(tls.ConnectionState) error) (*Client, error) {
	addr, err := loopbackTarget(target)
	if err != nil {
		return nil, err
	}
	return newClient(target, addr, identity, verify)
}

// NewPrivateLabClient allows an explicit private IPv4 receiver with both normal
// certificate verification and a leaf pin. Loopback constructors stay local.
func NewPrivateLabClient(target string, identity *tls.Config, fingerprint string) (*Client, error) {
	addr, err := targetAddress(target)
	if err != nil || !addr.Is4() || !addr.IsPrivate() {
		return nil, errors.New("expected a private IPv4 HTTPS event endpoint")
	}
	pin, err := hex.DecodeString(fingerprint)
	if err != nil || len(pin) != sha256.Size {
		return nil, errors.New("expected a SHA-256 receiver certificate fingerprint")
	}
	return newClient(target, addr, identity, func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
			return errors.New("unverified receiver certificate")
		}
		sum := sha256.Sum256(state.PeerCertificates[0].Raw)
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			return errors.New("unexpected receiver certificate")
		}
		return nil
	})
}

func newClient(target string, addr netip.Addr, identity *tls.Config, verify func(tls.ConnectionState) error) (*Client, error) {
	if identity == nil || identity.InsecureSkipVerify || identity.RootCAs == nil ||
		len(identity.Certificates) != 1 || identity.GetClientCertificate != nil || identity.VerifyPeerCertificate != nil ||
		identity.VerifyConnection != nil || identity.KeyLogWriter != nil {
		return nil, errors.New("expected an explicit mutual TLS identity")
	}
	cfg := identity.Clone()
	cfg.MinVersion = tls.VersionTLS13
	cfg.ServerName = addr.String()
	cfg.ClientSessionCache = nil
	// Verify identity and expiry on every delivery, including backlog replay.
	cfg.SessionTicketsDisabled = true
	cfg.VerifyConnection = verify
	dial := &net.Dialer{Timeout: time.Second}
	wire := &http.Transport{
		DialContext: dial.DialContext, TLSClientConfig: cfg, DisableCompression: true, DisableKeepAlives: true,
		MaxIdleConns: 1, MaxIdleConnsPerHost: 1, MaxConnsPerHost: 1, IdleConnTimeout: 3 * time.Second,
		TLSHandshakeTimeout: time.Second, ResponseHeaderTimeout: time.Second, MaxResponseHeaderBytes: 8192,
	}
	return &Client{target: target, client: &http.Client{
		Transport: wire, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) Close() { c.client.CloseIdleConnections() }

func (c *Client) Send(ctx context.Context, line []byte) error {
	event, err := events.ParseLine(line)
	if err != nil {
		return errors.New("invalid outbound event")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.target, bytes.NewReader(line))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if c.authorize != nil {
		if err := c.authorize(time.Now()); err != nil {
			return err
		}
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 400 && resp.StatusCode < 500 &&
			resp.StatusCode != http.StatusRequestTimeout && resp.StatusCode != http.StatusTooManyRequests {
			return ErrRejected
		}
		return errors.New("peer did not acknowledge event")
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil || len(payload) > 1024 {
		return errors.New("invalid acknowledgment length")
	}
	digest := sha256.Sum256(line)
	expected, err := json.Marshal(Ack{EventID: event.EventID, SHA256: hex.EncodeToString(digest[:])})
	if err != nil || !bytes.Equal(bytes.TrimSuffix(payload, []byte("\n")), expected) {
		return errors.New("acknowledgment does not match event")
	}
	return nil
}

func loopbackTarget(target string) (netip.Addr, error) {
	addr, err := targetAddress(target)
	if err != nil || !addr.IsLoopback() {
		return netip.Addr{}, errors.New("transport target is outside the loopback lab")
	}
	return addr, nil
}

func targetAddress(target string) (netip.Addr, error) {
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Fragment != "" ||
		parsed.RawQuery != "" || parsed.Path != "/events" || parsed.Port() == "" {
		return netip.Addr{}, errors.New("expected an HTTPS event endpoint")
	}
	addr, err := netip.ParseAddr(parsed.Hostname())
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, errors.New("expected a literal IP address")
	}
	return addr, nil
}
