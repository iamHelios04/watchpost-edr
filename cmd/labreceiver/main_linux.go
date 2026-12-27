//go:build linux

// labreceiver exercises durable Layer 2 ingestion for one authorized endpoint.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/transport"
	"helios.local/edr/schema/events"
)

const maxRecords = 4096
const pending = ".pending"

type receiver struct {
	dir      *os.File
	endpoint string
	pin      [sha256.Size]byte
	slots    chan struct{}
	count    int
}

func openStore(path, endpoint string, pin [sha256.Size]byte) (*receiver, error) {
	if !events.ValidUUID(endpoint) {
		return nil, errors.New("expected an endpoint UUIDv4")
	}
	fd, err := unix.Open(path, unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), path)
	fail := func(err error) (*receiver, error) { return nil, errors.Join(err, dir.Close()) }
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fail(err)
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 {
		return fail(errors.New("expected an owned mode-0700 store"))
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(err)
	}
	r := &receiver{dir: dir, endpoint: endpoint, pin: pin, slots: make(chan struct{}, 1)}
	prefix := endpoint + "-"
	recoverStage := false
	for {
		names, err := dir.Readdirnames(128)
		if err != nil && err != io.EOF {
			return fail(err)
		}
		for _, name := range names {
			if name == pending {
				recoverStage = true
				continue
			}
			id, ok := strings.CutPrefix(name, prefix)
			if !ok || !events.ValidUUID(id) || r.count >= maxRecords {
				return fail(errors.New("unexpected store entry or capacity exceeded"))
			}
			if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fail(err)
			}
			if st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) || st.Size < 3 || st.Size > events.MaxLine {
				return fail(errors.New("invalid stored record"))
			}
			r.count++
		}
		if err == io.EOF {
			break
		}
	}
	if recoverStage {
		if err := unix.Unlinkat(fd, pending, 0); err != nil {
			return fail(err)
		}
	}
	if err := dir.Sync(); err != nil {
		return fail(err)
	}
	return r, nil
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.VerifiedChains[0]) == 0 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	cert := req.TLS.VerifiedChains[0][0]
	digest := sha256.Sum256(cert.Raw)
	if subtle.ConstantTimeCompare(digest[:], r.pin[:]) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if req.URL.Path != "/events" || req.URL.RawQuery != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if req.Header.Get("Content-Type") != "application/x-ndjson" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	line, err := io.ReadAll(http.MaxBytesReader(w, req.Body, events.MaxLine))
	if err != nil {
		var limit *http.MaxBytesError
		if errors.As(err, &limit) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	event, err := events.ParseLine(line)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if event.Host.EndpointID != r.endpoint {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if status := r.persist(r.endpoint+"-"+event.EventID, line); status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	sum := sha256.Sum256(line)
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(transport.Ack{EventID: event.EventID, SHA256: hex.EncodeToString(sum[:])}); err != nil {
		log.Print("durable receipt could not be sent")
	}
}

// persist is serialized by the request slot and holds the store lock for the
// process lifetime. File sync precedes publication and directory sync precedes
// every receipt, including a retry after an uncertain directory sync.
func (r *receiver) persist(name string, line []byte) int {
	fd := int(r.dir.Fd())
	existing, err := unix.Openat(fd, name, unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	switch {
	case err == nil:
		f := os.NewFile(uintptr(existing), name)
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			_ = f.Close()
			return http.StatusServiceUnavailable
		}
		data, readErr := io.ReadAll(io.LimitReader(f, events.MaxLine+1))
		if errors.Join(readErr, f.Close()) != nil {
			return http.StatusServiceUnavailable
		}
		if !bytes.Equal(data, line) {
			return http.StatusConflict
		}
	case errors.Is(err, unix.ENOENT):
		if r.count >= maxRecords {
			return http.StatusTooManyRequests
		}
		if err := r.publish(fd, name, line); err != nil {
			log.Print("event publication failed")
			return http.StatusServiceUnavailable
		}
		r.count++
	default:
		return http.StatusServiceUnavailable
	}
	if err := r.dir.Sync(); err != nil {
		log.Print("receiver directory synchronization failed")
		return http.StatusServiceUnavailable
	}
	return http.StatusOK
}

func (r *receiver) publish(fd int, name string, line []byte) error {
	stage, err := unix.Openat(fd, pending, unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(stage), pending)
	_, err = f.Write(line)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err == nil {
		err = unix.Renameat2(fd, pending, fd, name, unix.RENAME_NOREPLACE)
	}
	if err != nil {
		return errors.Join(err, unix.Unlinkat(fd, pending, 0))
	}
	return nil
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8443", "loopback listen address")
	state := flag.String("state", "", "existing private mode-0700 store")
	endpoint := flag.String("endpoint-id", "", "allowed endpoint UUIDv4")
	pinText := flag.String("client-sha256", "", "SHA-256 fingerprint of the authorized client leaf certificate in DER form")
	ca := flag.String("client-ca", "", "client trust roots in PEM format")
	cert := flag.String("cert", "", "server certificate in PEM format")
	key := flag.String("key", "", "server private key in PEM format")
	flag.Parse()
	host, _, err := net.SplitHostPort(*listen)
	ip, parseErr := netip.ParseAddr(host)
	if err != nil || parseErr != nil || !ip.IsLoopback() || flag.NArg() != 0 {
		return errors.New("expected a loopback host and port")
	}
	var pin [sha256.Size]byte
	if len(*pinText) != hex.EncodedLen(len(pin)) {
		return errors.New("expected a 64-character client fingerprint")
	}
	if _, err := hex.Decode(pin[:], []byte(*pinText)); err != nil {
		return errors.New("invalid client fingerprint")
	}
	if *state == "" {
		return errors.New("expected an explicit state directory")
	}
	root := x509.NewCertPool()
	pem, err := os.ReadFile(*ca)
	if err != nil || !root.AppendCertsFromPEM(pem) {
		return errors.New("cannot load client CA")
	}
	store, err := openStore(filepath.Clean(*state), *endpoint, pin)
	if err != nil {
		return err
	}
	defer store.dir.Close()
	srv := &http.Server{
		Addr: *listen, Handler: store, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: root},
	}
	return srv.ListenAndServeTLS(*cert, *key)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(fmt.Errorf("lab receiver: %w", err))
	}
}
