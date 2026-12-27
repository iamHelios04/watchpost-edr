//go:build linux

package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"helios.local/edr/schema/events"
)

const maxBindings = 16
const maxRegistryBytes = 16384

type endpointBinding struct {
	Tenant       string   `json:"tenant_id"`
	Endpoint     string   `json:"endpoint_id"`
	Source       string   `json:"source_ip,omitempty"`
	Fingerprints []string `json:"client_sha256"`
}

type registry struct {
	byPin  map[[sha256.Size]byte]*receiver
	stores []*receiver
}

func closeRegistry(r *registry) error {
	var err error
	for _, store := range r.stores {
		err = errors.Join(err, store.dir.Close())
	}
	return err
}

func parsePin(raw string) ([sha256.Size]byte, error) {
	var pin [sha256.Size]byte
	if len(raw) != hex.EncodedLen(len(pin)) {
		return pin, errors.New("expected a 64-character certificate fingerprint")
	}
	_, err := hex.Decode(pin[:], []byte(raw))
	return pin, err
}

func readRegistry(path string) ([]endpointBinding, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Size > maxRegistryBytes {
		return nil, errors.New("expected a bounded, caller-owned mode-0600 registry")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRegistryBytes+1))
	if err != nil || len(raw) > maxRegistryBytes {
		return nil, errors.New("cannot read bounded registry")
	}
	var bindings []endpointBinding
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&bindings); err != nil {
		return nil, errors.New("invalid endpoint registry")
	}
	if d.Decode(new(any)) != io.EOF || len(bindings) == 0 || len(bindings) > maxBindings {
		return nil, errors.New("invalid registry size or trailing data")
	}
	return bindings, nil
}

func openRegistry(path, root string, lan bool, seal cipher.AEAD, verifyOnly bool) (*registry, error) {
	bindings, err := readRegistry(path)
	if err != nil {
		return nil, err
	}
	r := &registry{byPin: make(map[[sha256.Size]byte]*receiver)}
	fail := func(err error) (*registry, error) { return nil, errors.Join(err, closeRegistry(r)) }
	for _, b := range bindings {
		if !events.ValidUUID(b.Tenant) || !events.ValidUUID(b.Endpoint) ||
			len(b.Fingerprints) < 1 || len(b.Fingerprints) > 2 {
			return fail(errors.New("invalid endpoint binding"))
		}
		var source netip.Addr
		if lan {
			source, err = netip.ParseAddr(b.Source)
			if err != nil || !source.Is4() || !source.IsPrivate() {
				return fail(errors.New("LAN endpoint binding requires a private source IP"))
			}
		} else if b.Source != "" {
			return fail(errors.New("source IP bindings require the LAN listener"))
		}
		// The authenticated certificate selects the directory. No tenant label
		// supplied by the request can change this selection.
		store, err := openProtectedStore(filepath.Join(root, b.Tenant, b.Endpoint), b.Endpoint, b.Tenant+"/"+b.Endpoint, [sha256.Size]byte{}, seal, verifyOnly)
		if err != nil {
			return fail(err)
		}
		r.stores = append(r.stores, store)
		store.clientIP = source
		for _, raw := range b.Fingerprints {
			pin, err := parsePin(raw)
			if err != nil || r.byPin[pin] != nil {
				return fail(errors.New("invalid or duplicate endpoint certificate fingerprint"))
			}
			r.byPin[pin] = store
		}
	}
	return r, nil
}

func (r *registry) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	pin, ok := verifiedClient(req)
	if !ok || r.byPin[pin] == nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	r.byPin[pin].ingest(w, req)
}
