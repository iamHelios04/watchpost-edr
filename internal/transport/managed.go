package transport

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net/url"
	"time"
)

// PeerPolicy is an explicit lab trust snapshot. Each accepted peer must have
// one URI SAN and a current full CRL from the direct issuing CA.
type PeerPolicy struct {
	uri   string
	floor uint64
	lists []*x509.RevocationList
}

func managedURI(identity string) (*url.URL, error) {
	uri, err := url.Parse(identity)
	if err != nil || uri.Scheme != "spiffe" || uri.Host == "" || uri.User != nil || uri.Port() != "" ||
		uri.Path == "" || uri.Fragment != "" || uri.RawQuery != "" || uri.String() != identity {
		return nil, errors.New("invalid managed identity URI")
	}
	return uri, nil
}

func NewPeerPolicy(identity string, minimum uint64, document []byte) (*PeerPolicy, error) {
	if _, err := managedURI(identity); err != nil || minimum == 0 || len(document) == 0 || len(document) > 65536 {
		return nil, errors.New("invalid managed peer identity or CRL policy")
	}
	policy := &PeerPolicy{uri: identity, floor: minimum}
	for document = bytes.TrimSpace(document); len(document) > 0; document = bytes.TrimSpace(document) {
		if !bytes.HasPrefix(document, []byte("-----BEGIN X509 CRL-----")) {
			return nil, errors.New("invalid full CRL PEM")
		}
		block, rest := pem.Decode(document)
		if block == nil || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(policy.lists) >= 8 {
			return nil, errors.New("invalid full CRL PEM")
		}
		list, err := x509.ParseRevocationList(block.Bytes)
		if err != nil || list.Number == nil || !list.Number.IsUint64() || list.NextUpdate.IsZero() || !list.NextUpdate.After(list.ThisUpdate) {
			return nil, errors.New("invalid numbered CRL")
		}
		for _, ext := range list.Extensions {
			if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}) || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}) {
				return nil, errors.New("delta, scoped or critical CRL extension unsupported")
			}
		}
		for _, entry := range list.RevokedCertificateEntries {
			for _, ext := range entry.Extensions {
				if ext.Critical || ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) {
					return nil, errors.New("indirect or critical CRL entry unsupported")
				}
			}
		}
		policy.lists = append(policy.lists, list)
		document = rest
	}
	if len(policy.lists) == 0 {
		return nil, errors.New("missing full CRL")
	}
	return policy, nil
}

func (p *PeerPolicy) check(state tls.ConnectionState, now time.Time) error {
	for _, chain := range state.VerifiedChains {
		if len(chain) != 2 {
			continue
		}
		leaf, issuer := chain[0], chain[1]
		if len(leaf.URIs) != 1 || leaf.URIs[0].String() != p.uri {
			continue
		}
		var selected *x509.RevocationList
		conflict := false
		for _, list := range p.lists {
			if !bytes.Equal(list.RawIssuer, issuer.RawSubject) || list.CheckSignatureFrom(issuer) != nil {
				continue
			}
			if selected == nil || list.Number.Cmp(selected.Number) > 0 {
				selected, conflict = list, false
			} else if list.Number.Cmp(selected.Number) == 0 && !bytes.Equal(list.Raw, selected.Raw) {
				conflict = true
			}
		}
		if selected == nil || conflict || selected.Number.Uint64() < p.floor ||
			now.Before(selected.ThisUpdate) || !now.Before(selected.NextUpdate) {
			continue
		}
		revoked := false
		for _, entry := range selected.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
				revoked = true
				break
			}
		}
		if !revoked {
			return nil
		}
	}
	return errors.New("peer identity or revocation policy did not authorize the connection")
}

func NewManagedLoopbackClient(target string, identity *tls.Config, policy *PeerPolicy) (*Client, error) {
	if policy == nil {
		return nil, errors.New("missing managed peer policy")
	}
	return newLoopbackClient(target, identity, func(state tls.ConnectionState) error {
		return policy.check(state, time.Now())
	})
}

// VerifyClient checks an endpoint's client certificate against explicit
// issuer roots and the selected revocation snapshot.
func (p *PeerPolicy) VerifyClient(pair tls.Certificate, roots *x509.CertPool, now time.Time) error {
	if p == nil || len(pair.Certificate) == 0 || roots == nil || now.IsZero() {
		return errors.New("missing endpoint certificate or issuer roots")
	}
	// Check the actual wire certificate, never a separately cached Leaf.
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return err
	}
	intermediates := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		intermediates.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return err
	}
	return p.check(tls.ConnectionState{VerifiedChains: chains}, now)
}
