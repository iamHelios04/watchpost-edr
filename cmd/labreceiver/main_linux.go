//go:build linux

// labreceiver exercises durable Layer 2 ingestion for one authorized endpoint.
package main

import (
	"bytes"
	"crypto/cipher"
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
	clientIP netip.Addr
	pin      [sha256.Size]byte
	seal     cipher.AEAD
	scope    string
	slots    chan struct{}
	count    int
}

func openStore(path, endpoint string, pin [sha256.Size]byte) (*receiver, error) {
	return openProtectedStore(path, endpoint, endpoint, pin, nil, false)
}

func openProtectedStore(path, endpoint, scope string, pin [sha256.Size]byte, seal cipher.AEAD, verifyOnly bool) (*receiver, error) {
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
	r := &receiver{dir: dir, endpoint: endpoint, pin: pin, seal: seal, scope: scope, slots: make(chan struct{}, 1)}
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
			line, err := r.readStored(name)
			if err != nil {
				return fail(errors.New("cannot authenticate stored record"))
			}
			event, err := events.ParseLine(line)
			if err != nil || event.Host.EndpointID != endpoint || event.EventID != id {
				return fail(errors.New("stored record does not match its identity"))
			}
			r.count++
		}
		if err == io.EOF {
			break
		}
	}
	if recoverStage && verifyOnly {
		return fail(errors.New("store has an unpublished record"))
	}
	if verifyOnly {
		return r, nil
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

func verifiedClient(req *http.Request) ([sha256.Size]byte, bool) {
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.VerifiedChains[0]) == 0 {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(req.TLS.VerifiedChains[0][0].Raw), true
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	digest, ok := verifiedClient(req)
	if !ok || subtle.ConstantTimeCompare(digest[:], r.pin[:]) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	r.ingest(w, req)
}

func (r *receiver) ingest(w http.ResponseWriter, req *http.Request) {
	if r.clientIP.IsValid() {
		remote, err := netip.ParseAddrPort(req.RemoteAddr)
		if err != nil || remote.Addr() != r.clientIP {
			w.WriteHeader(http.StatusForbidden)
			return
		}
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
	data, err := r.readStored(name)
	switch {
	case err == nil:
		if !bytes.Equal(data, line) {
			return http.StatusConflict
		}
	case errors.Is(err, unix.ENOENT):
		if r.count >= maxRecords {
			return http.StatusTooManyRequests
		}
		data := line
		if r.seal != nil {
			data = r.seal.Seal(nil, nil, line, r.recordContext(name))
		}
		if err := r.publish(fd, name, data); err != nil {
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

func (r *receiver) readStored(name string) ([]byte, error) {
	fd, err := unix.Openat(int(r.dir.Fd()), name, unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	maximum := int64(events.MaxLine + r.overhead())
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode != unix.S_IFREG|0600 || st.Uid != uint32(os.Geteuid()) ||
		st.Size < int64(3+r.overhead()) || st.Size > maximum {
		return nil, errors.New("invalid stored record")
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || len(data) != int(st.Size) {
		return nil, errors.New("cannot read complete stored record")
	}
	if r.seal != nil {
		return r.seal.Open(nil, nil, data, r.recordContext(name))
	}
	return data, nil
}

func (r *receiver) overhead() int {
	if r.seal != nil {
		return r.seal.Overhead()
	}
	return 0
}

func (r *receiver) recordContext(name string) []byte {
	return []byte("watchpost-receiver-v1\x00" + r.scope + "\x00" + name)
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
	listen := flag.String("listen", "127.0.0.1:8443", "loopback or explicit private IPv4 listen address")
	behaviorTenant := flag.String("behavior-tenant", "", "describe or compare an encrypted behavioral snapshot")
	baselineRoot := flag.String("baseline-state", "", "approved historical receiver snapshot root")
	baselineSHA := flag.String("baseline-sha256", "", "approved scoped dataset digest")
	detectTenant := flag.String("detect-tenant", "", "evaluate Layer 3 rules on one encrypted offline tenant/endpoint partition")
	verifyOnly := flag.Bool("verify-store", false, "authenticate a stopped encrypted store without opening a listener")
	clientIP := flag.String("allow-client-ip", "", "single private IPv4 peer required when listening on the LAN")
	state := flag.String("state", "", "existing receiver state directory")
	storageKey := flag.String("storage-key", "", "private 32-byte AES key required for LAN storage")
	bindings := flag.String("registry", "", "optional private tenant and endpoint certificate registry")
	endpoint := flag.String("endpoint-id", "", "allowed endpoint UUIDv4")
	pinText := flag.String("client-sha256", "", "SHA-256 fingerprint of the authorized client leaf certificate in DER form")
	ca := flag.String("client-ca", "", "client trust roots in PEM format")
	cert := flag.String("cert", "", "server certificate in PEM format")
	key := flag.String("key", "", "server private key in PEM format")
	finding := flag.String("open-finding", "", "open a reproduced finding from the selected detection or behavior scope")
	format := flag.String("case-format", "html", "investigation export format")
	audit := flag.String("investigation-audit", "", "dedicated private audit directory")
	taskRoot := flag.String("task-root", "", "pinned administrative Ed25519 PEM for signed task trust bundles")
	taskFloor := flag.Uint64("task-min-revision", 0, "minimum permitted signed trust revision")
	taskLive := flag.Bool("task-live", false, "review a trusted local sensor stream for a signed task start")
	taskTrust := flag.String("task-trust", "", "operator-provisioned scoped runtime and approval registry")
	taskApproval := flag.String("task-approval", "", "signed independent task scope")
	taskApprovalSig := flag.String("task-approval-signature", "", "detached task approval signature")
	taskTenant := flag.String("task-tenant", "", "evaluate a signed task declaration against an encrypted snapshot")
	taskDeclaration := flag.String("task-declaration", "", "signed Layer 7 task declaration JSON")
	taskSignature := flag.String("task-signature", "", "detached binary Ed25519 task signature")
	taskAuthority := flag.String("task-authority", "", "operator-pinned Ed25519 public key in PEM")
	flag.Parse()
	if *taskRoot != "" || *taskFloor != 0 || *taskLive || *taskTrust != "" || *taskApproval != "" || *taskApprovalSig != "" || *taskTenant != "" || *taskDeclaration != "" || *taskSignature != "" || *taskAuthority != "" {
		if flag.NArg() != 0 || *verifyOnly || *bindings != "" || *clientIP != "" || *pinText != "" ||
			*ca != "" || *cert != "" || *key != "" || *listen != "127.0.0.1:8443" ||
			*behaviorTenant != "" || *detectTenant != "" || *finding != "" || *format != "html" ||
			*baselineRoot != "" || *baselineSHA != "" {
			return errors.New("task analysis requires an dedicated analysis scope")
		}
		return (taskOptions{
			admin: *taskRoot, floor: *taskFloor, live: *taskLive, root: *state, key: *storageKey, tenant: *taskTenant, endpoint: *endpoint,
			trust: *taskTrust, approval: *taskApproval, approvalSig: *taskApprovalSig, declaration: *taskDeclaration, signature: *taskSignature, authority: *taskAuthority, audit: *audit,
		}).evaluate(os.Stdout)
	}
	if *finding == "" && (*audit != "" || *format != "html") {
		return errors.New("case options require a finding")
	}
	if *finding != "" && (*audit == "" || (*behaviorTenant == "") == (*detectTenant == "")) {
		return errors.New("choose one finding scope and an audit directory")
	}
	if *behaviorTenant == "" && (*baselineRoot != "" || *baselineSHA != "") {
		return errors.New("baseline options require behavior mode")
	}
	if *detectTenant != "" || *behaviorTenant != "" {
		if flag.NArg() != 0 || *verifyOnly || *bindings != "" || *clientIP != "" || *pinText != "" ||
			*ca != "" || *cert != "" || *key != "" || *listen != "127.0.0.1:8443" {
			return errors.New("detection accepts only state, storage key, tenant and endpoint")
		}
		if *finding != "" {
			tenant := *detectTenant
			if *behaviorTenant != "" {
				tenant = *behaviorTenant
			}
			return (caseOptions{root: *state, key: *storageKey, tenant: tenant, endpoint: *endpoint, id: *finding, format: *format, audit: *audit, baseline: *baselineRoot, approved: *baselineSHA, behavioral: *behaviorTenant != ""}).open(os.Stdout)
		}
		if *behaviorTenant != "" {
			if *detectTenant != "" {
				return errors.New("choose one analysis mode")
			}
			return analyzeBehavior(*state, *storageKey, *behaviorTenant, *endpoint, *baselineRoot, *baselineSHA, os.Stdout)
		}
		return analyzeStore(*state, *storageKey, *detectTenant, *endpoint, os.Stdout)
	}
	host, _, err := net.SplitHostPort(*listen)
	ip, parseErr := netip.ParseAddr(host)
	if err != nil || parseErr != nil || ip.Zone() != "" || flag.NArg() != 0 {
		return errors.New("expected a literal IP and port")
	}
	lan := !ip.IsLoopback()
	if lan && (!ip.Is4() || !ip.IsPrivate()) {
		return errors.New("LAN listener requires a private IPv4 address")
	}
	if *bindings != "" && (*endpoint != "" || *pinText != "" || *clientIP != "") {
		return errors.New("registry mode uses only registry endpoint and source bindings")
	}
	if *state == "" {
		return errors.New("expected an explicit state directory")
	}
	if (lan || *verifyOnly) && *storageKey == "" {
		return errors.New("LAN ingestion and offline verification require an encrypted store")
	}
	seal, err := storageCipher(*storageKey)
	if err != nil {
		return err
	}
	var handler http.Handler
	var stores []*receiver
	if *bindings != "" {
		registry, err := openRegistry(*bindings, filepath.Clean(*state), lan, seal, *verifyOnly)
		if err != nil {
			return err
		}
		defer closeRegistry(registry)
		handler = registry
		stores = registry.stores
	} else {
		pin, err := parsePin(*pinText)
		if err != nil {
			return err
		}
		var allowed netip.Addr
		if lan {
			allowed, err = netip.ParseAddr(*clientIP)
			if err != nil || !allowed.Is4() || !allowed.IsPrivate() {
				return errors.New("LAN listener requires one approved private IPv4 peer")
			}
		} else if *clientIP != "" {
			return errors.New("client IP restriction requires the LAN listener")
		}
		store, err := openProtectedStore(filepath.Clean(*state), *endpoint, *endpoint, pin, seal, *verifyOnly)
		if err != nil {
			return err
		}
		defer store.dir.Close()
		store.clientIP = allowed
		handler = store
		stores = []*receiver{store}
	}
	if *verifyOnly {
		total := 0
		for _, store := range stores {
			total += store.count
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			Stores  int `json:"stores"`
			Records int `json:"records"`
		}{Stores: len(stores), Records: total})
	}
	root := x509.NewCertPool()
	pem, err := os.ReadFile(*ca)
	if err != nil || !root.AppendCertsFromPEM(pem) {
		return errors.New("cannot load client CA")
	}
	srv := &http.Server{
		Addr: *listen, Handler: handler, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 3 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: root},
	}
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	defer listener.Close()
	return srv.ServeTLS(cappedListener{Listener: listener, active: make(chan struct{}, 32)}, *cert, *key)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(fmt.Errorf("lab receiver: %w", err))
	}
}
