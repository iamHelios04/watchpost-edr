//go:build linux

package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/transport"
	"helios.local/edr/schema/events"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		class := "failed"
		switch {
		case errors.Is(err, spool.ErrFull):
			class = "full"
		case errors.Is(err, spool.ErrExpired):
			class = "expired"
		case errors.Is(err, unix.ENOSPC):
			class = "disk_full"
		case errors.Is(err, unix.EWOULDBLOCK):
			class = "busy"
		}
		fmt.Fprintf(os.Stderr, "{\"state\":%q}\n", class)
		os.Exit(1)
	}
}

func run(args []string) (err error) {
	flags := flag.NewFlagSet("labspool", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	historyEndpoint := flags.String("history-endpoint", "", "endpoint for private retained process history")
	recovery := flags.String("recovery-dir", "", "private directory for authenticated recovery")
	resumeRecovery := flags.Bool("resume-recovery", false, "verify an interrupted recovery destination before resuming")
	dir := flags.String("directory", "", "existing private spool directory")
	keyFD := flags.Int("key-fd", -1, "inherited pipe carrying 32 key bytes")
	nextKeyFD := flags.Int("next-key-fd", -1, "inherited pipe carrying the replacement 32-byte key")
	maxBytes := flags.Int64("max-bytes", 1<<20, "ciphertext byte budget")
	maxRecords := flags.Int("max-records", 256, "record count budget")
	maxAge := flags.Duration("max-age", time.Hour, "maximum age for replay")
	target := flags.String("target", "", "HTTPS event endpoint")
	receiverPin := flags.String("private-receiver-sha256", "", "receiver leaf certificate fingerprint for private IPv4 replay")
	cert := flags.String("tls-cert", "", "lab client certificate PEM")
	private := flags.String("tls-key", "", "private lab client key PEM")
	ca := flags.String("tls-ca", "", "lab receiver trust roots PEM")
	receiverDocument := flags.String("receiver-document", "", "signed receiver authority snapshot")
	receiverKey := flags.String("receiver-key", "", "pinned raw Ed25519 receiver authorization public key")
	receiverMinimum := flags.Uint64("receiver-min-revision", 0, "minimum authorized receiver revision")
	peer := flags.String("tls-peer-uri", "", "expected peer URI SAN in managed mode")
	crl := flags.String("tls-crl", "", "numbered full issuer CRLs in managed mode")
	crlFloor := flags.Uint64("tls-min-crl", 0, "operator-supplied CRL number floor")
	revocationsDir := flags.String("revocations-dir", "", "private endpoint CRL state for scheduled maintenance")
	identityDir := flags.String("identity-dir", "", "existing private endpoint identity directory")
	identityURI := flags.String("identity-uri", "", "authorized endpoint URI SAN")
	identityCRL := flags.String("identity-crl", "", "optional full CRL for the local endpoint certificate")
	identityFloor := flags.Uint64("identity-min-crl", 0, "minimum acceptable local endpoint CRL number")
	request := flags.String("identity-request", "", "path to the CSR approved for issuance")
	issuerState := flags.String("issuer-state", "", "private directory for automatic CRL publication")
	renewBefore := flags.Duration("renew-before", 15*time.Minute, "lead time for an authorized endpoint renewal")
	identityLife := flags.Duration("identity-life", time.Hour, "issued endpoint certificate validity")
	transition := flags.String("transition-permit", "", "operator signed single leaf replacement")
	operator := flags.String("transition-key", "", "pinned endpoint recovery verification key")
	identityCA := flags.String("identity-ca", "", "trusted endpoint certificate issuer roots")
	if err := flags.Parse(args); err != nil || flags.NArg() < 1 || flags.NArg() > 2 {
		return errors.New("invalid spool arguments")
	}
	command := flags.Arg(0)
	if *receiverPin != "" && (command != "send" || *target == "" || *peer != "" || *crl != "" ||
		*crlFloor != 0 || *identityDir != "" || *receiverDocument != "") {
		return errors.New("private replay requires explicit static TLS identity")
	}
	historyQuery := command == "history-timeline" || command == "history-lineage" || command == "history-parents"
	if (*historyEndpoint != "") != historyQuery {
		return errors.New("invalid history scope")
	}
	if (*recovery != "") != (command == "recover") || *resumeRecovery && command != "recover" {
		return errors.New("invalid recovery destination")
	}
	if command == "transition-issuer" {
		if flags.NArg() != 1 || *private != "" || *issuerState != "" || *identityDir == "" || *revocationsDir == "" || *identityDir == *revocationsDir {
			return errors.New("invalid transition settings")
		}
		ticket, err := readPEM(*transition, false)
		if err != nil {
			return err
		}
		key, err := readPEM(*operator, false)
		if err != nil {
			return err
		}
		issuer, err := readPEM(*identityCA, false)
		if err != nil {
			return err
		}
		reply, err := readPEM(*cert, false)
		if err != nil {
			return err
		}
		trust := transport.EndpointTrust{URI: *identityURI, Minimum: *identityFloor, IssuerPEM: issuer, IdentityDirectory: *identityDir, Directory: *revocationsDir}
		return trust.TransitionIssuer(ticket, key, reply, time.Now())
	}
	if *operator != "" || *transition != "" {
		return errors.New("unexpected transition authorization")
	}
	if command == "import-receiver-trust" {
		if flags.NArg() != 1 || *receiverDocument == "" || *receiverKey == "" || *receiverMinimum == 0 || *peer == "" || *crlFloor == 0 || *identityURI == "" || *dir == "" {
			return errors.New("invalid receiver trust import")
		}
		pub, err := readPEM(*receiverKey, false)
		if err != nil {
			return err
		}
		raw, err := readPEM(*receiverDocument, false)
		if err != nil {
			return err
		}
		trust := transport.ReceiverTrust{Directory: *dir, Minimum: *receiverMinimum, Key: pub}
		return trust.Import(raw, *identityURI, *peer, *crlFloor, time.Now())
	}
	if *receiverDocument != "" || *receiverKey != "" || *receiverMinimum != 0 {
		return errors.New("receiver policy requires explicit import")
	}
	if command == "import-revocations" {
		if flags.NArg() != 1 || *identityDir == "" || *identityCA == "" || *identityCRL == "" {
			return errors.New("revocation import requires an explicit state directory, issuer and snapshot")
		}
		issuer, err := readPEM(*identityCA, false)
		if err != nil {
			return err
		}
		raw, err := readPEM(*identityCRL, false)
		if err != nil {
			return err
		}
		return transport.ImportRevocations(*identityDir, issuer, raw, time.Now())
	}

	if command == "issue-identity" || command == "publish-revocations" {
		if flags.NArg() != 1 || *identityCA == "" || *private == "" {
			return errors.New("issuer requires explicit CA and key")
		}
		return signIdentity(command, *identityCA, *private, *request, *identityURI, *crl, *cert, *issuerState, *identityLife)
	}
	if command == "maintain-identity" {
		if flags.NArg() != 1 || *identityDir == "" || *revocationsDir == "" || *identityURI == "" || *identityCA == "" || *identityCRL == "" || *identityFloor == 0 || *private != "" || *issuerState != "" || *request != "" {
			return errors.New("invalid endpoint maintenance arguments")
		}
		issuer, err := readPEM(*identityCA, false)
		if err != nil {
			return err
		}
		snapshot, err := readPEM(*identityCRL, false)
		if err != nil {
			return err
		}
		var reply []byte
		var replyErr error
		if *cert != "" {
			reply, replyErr = readPEM(*cert, false)
			if errors.Is(replyErr, os.ErrNotExist) {
				replyErr = nil
			}
			if replyErr != nil {
				reply = nil
			}
		}
		trust := transport.EndpointTrust{Directory: *revocationsDir, IdentityDirectory: *identityDir, URI: *identityURI, Minimum: *identityFloor, IssuerPEM: issuer}
		state, err := trust.ReconcileIdentity(snapshot, reply, *renewBefore, time.Now())
		if err := errors.Join(err, replyErr); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(struct {
			State string `json:"state"`
		}{state})
	}
	if command == "renew-identity" {
		if flags.NArg() != 1 || *identityDir == "" || *identityURI == "" || *identityCA == "" || *identityCRL == "" || *identityFloor == 0 || *private != "" || *issuerState != "" || *request != "" {
			return errors.New("renewal requires endpoint trust and no signing material")
		}
		return renew(*identityDir, *identityURI, *identityCA, *identityCRL, *identityFloor, *renewBefore, *cert)
	}
	if command == "request-identity" || command == "activate-identity" {
		if flags.NArg() != 1 || *identityDir == "" || *identityURI == "" {
			return errors.New("invalid endpoint enrollment arguments")
		}
		return enroll(command, *identityDir, *identityURI, *identityCA, *cert)
	}
	if *dir == "" || *keyFD < 3 {
		return errors.New("invalid spool arguments")
	}
	if command == "ack" || command == "lineage" || historyQuery {
		if flags.NArg() != 2 || !events.ValidUUID(flags.Arg(1)) {
			return errors.New("invalid acknowledgment")
		}
	} else if (command != "recover" && command != "put" && command != "replay" && command != "expire" && command != "send" && command != "rotate-key") || flags.NArg() != 1 {
		return errors.New("invalid spool command")
	}
	if command == "rotate-key" {
		if *nextKeyFD < 3 || *nextKeyFD == *keyFD {
			return errors.New("rotation requires distinct key pipes")
		}
	} else if *nextKeyFD != -1 {
		return errors.New("replacement key is only accepted during rotation")
	}
	var key [32]byte
	if err := readSpoolKey(*keyFD, &key); err != nil {
		return err
	}
	defer clear(key[:])
	if historyQuery {
		history, err := spool.OpenHistory(*dir, key[:], *historyEndpoint, 0)
		clear(key[:])
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
		defer stop()
		var chain any
		var readErr error
		if command == "history-timeline" {
			chain, readErr = history.Timeline(ctx, flags.Arg(1))
		} else if command == "history-parents" {
			chain, readErr = history.Parents(ctx, flags.Arg(1))
		} else {
			chain, readErr = history.Lineage(ctx, flags.Arg(1))
		}
		if err := errors.Join(readErr, history.Close()); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(chain)
	}
	limits := spool.Limits{Records: *maxRecords, Bytes: *maxBytes, Age: *maxAge}
	if command == "recover" {
		ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
		defer stop()
		recoverTo := spool.Recover
		if *resumeRecovery {
			recoverTo = spool.ResumeRecovery
		}
		report, err := recoverTo(ctx, *dir, *recovery, key[:], limits)
		return errors.Join(err, json.NewEncoder(os.Stderr).Encode(report))
	}
	if command == "rotate-key" {
		var nextKey [32]byte
		if err := readSpoolKey(*nextKeyFD, &nextKey); err != nil {
			return err
		}
		defer clear(nextKey[:])
		ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
		defer stop()
		count, err := spool.Rotate(ctx, *dir, key[:], nextKey[:], limits)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stderr).Encode(struct {
			State   string `json:"state"`
			Rotated int    `json:"rotated_records"`
		}{"complete", count})
	}
	s, err := spool.Open(*dir, key[:], limits)
	clear(key[:])
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	count := 0
	switch command {
	case "put":
		reader := bufio.NewReaderSize(os.Stdin, events.MaxLine+1)
		for {
			line, e := reader.ReadSlice('\n')
			if e == io.EOF && len(line) == 0 {
				break
			}
			if e != nil {
				return e
			}
			if e = s.Append(line, time.Now()); e != nil {
				return e
			}
			count++
		}
	case "lineage":
		ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
		defer stop()
		chain, e := s.Lineage(ctx, flags.Arg(1))
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(chain)
	case "replay":
		err = s.Replay(time.Now(), func(line []byte) error {
			if _, err := os.Stdout.Write(line); err != nil {
				return err
			}
			count++
			return nil
		})
	case "send":
		var pair tls.Certificate
		var e error
		if *identityDir != "" || *identityURI != "" || *identityCA != "" || *identityCRL != "" || *identityFloor != 0 {
			if *identityDir == "" || *identityURI == "" || *identityCA == "" || *cert != "" || *private != "" ||
				*peer == "" || *crl == "" || *crlFloor == 0 {
				return errors.New("managed enrollment requires managed transport and explicit endpoint roots")
			}
			pair, e = activeIdentity(*identityDir, *identityURI, *identityCA, *identityCRL, *identityFloor)
		} else {
			pair, e = manualIdentity(*cert, *private)
		}
		if e != nil {
			return e
		}
		client, e := labTransport(*target, pair, *ca, *peer, *crl, *crlFloor, *receiverPin)
		if e != nil {
			return e
		}
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		count, err = s.SendPending(time.Now(), func(line []byte) error { return client.Send(ctx, line) })
	case "ack":
		err = s.Ack(flags.Arg(1))
	case "expire":
		count, err = s.Expire(time.Now())
	}
	if err != nil {
		return err
	}
	return reportSpool(count, s.Recovered)
}

func readSpoolKey(fd int, key *[32]byte) error {
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return err
	}
	mode, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFIFO || mode&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.New("spool key must arrive on a dedicated read-only pipe")
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "key-pipe")
	if err := f.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return errors.Join(err, f.Close())
	}
	_, readErr := io.ReadFull(f, key[:])
	if err := errors.Join(readErr, f.Close()); err != nil {
		clear(key[:])
		return err
	}
	return nil
}

func reportSpool(count, recovered int) error {
	return json.NewEncoder(os.Stderr).Encode(struct {
		State     string `json:"state"`
		Records   int    `json:"records"`
		Recovered int    `json:"recovered_partial_writes"`
	}{"complete", count, recovered})
}

// renew emits only a public CSR when due, or authenticates a pending reply.
// The authority is a separate operator process and never shares its key here.
func renew(directory, uri, caPath, crlPath string, floor uint64, lead time.Duration, reply string) (err error) {
	if lead <= 0 || lead > 24*time.Hour {
		return errors.New("invalid renewal window")
	}
	roots, err := trustRoots(caPath)
	if err != nil {
		return err
	}
	store, err := transport.OpenIdentity(directory, uri)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	raw, err := readPEM(crlPath, false)
	if err != nil {
		return err
	}
	policy, err := transport.NewPeerPolicy(uri, floor, raw)
	if err != nil {
		return err
	}
	now := time.Now()
	active, err := store.Certificate(roots, now)
	if err != nil {
		return err
	}
	if err = policy.VerifyClient(active, roots, now); err != nil {
		return err
	}
	if reply != "" {
		issued, err := readPEM(reply, false)
		if err != nil {
			return err
		}
		return store.ActivateRenewal(issued, roots, policy, now)
	}
	if active.Leaf.NotAfter.After(now.Add(lead)) {
		return nil
	}
	csr, err := store.Request()
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(csr)
	return err
}

func enroll(command, directory, uri, caPath, certPath string) (err error) {
	store, err := transport.OpenIdentity(directory, uri)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if command == "request-identity" {
		csr, err := store.Request()
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(csr)
		return err
	}
	cert, err := readPEM(certPath, false)
	if err != nil {
		return err
	}
	pool, err := trustRoots(caPath)
	if err != nil {
		return err
	}
	return store.Activate(cert, pool, time.Now())
}

func activeIdentity(directory, uri, caPath, crlPath string, floor uint64) (_ tls.Certificate, err error) {
	pool, err := trustRoots(caPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	store, err := transport.OpenIdentity(directory, uri)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	now := time.Now()
	pair, err := store.Certificate(pool, now)
	if err != nil {
		return tls.Certificate{}, err
	}
	if crlPath != "" || floor != 0 {
		raw, err := readPEM(crlPath, false)
		if err != nil {
			return tls.Certificate{}, err
		}
		policy, err := transport.NewPeerPolicy(uri, floor, raw)
		if err != nil {
			return tls.Certificate{}, err
		}
		if err := policy.VerifyClient(pair, pool, now); err != nil {
			return tls.Certificate{}, err
		}
	}
	return pair, nil
}

func manualIdentity(certPath, keyPath string) (tls.Certificate, error) {
	cert, err := readPEM(certPath, false)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := readPEM(keyPath, true)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(key)
	return tls.X509KeyPair(cert, key)
}

func trustRoots(path string) (*x509.CertPool, error) {
	root, err := readPEM(path, false)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return nil, errors.New("invalid trust roots")
	}
	return pool, nil
}

func labTransport(target string, pair tls.Certificate, caPath, peer, crl string, floor uint64, receiverPin string) (*transport.Client, error) {
	pool, err := trustRoots(caPath)
	if err != nil {
		return nil, err
	}
	identity := &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool}
	if receiverPin != "" {
		return transport.NewPrivateLabClient(target, identity, receiverPin)
	}
	if peer == "" && crl == "" && floor == 0 {
		return transport.NewLoopbackClient(target, identity)
	}
	raw, err := readPEM(crl, false)
	if err != nil {
		return nil, err
	}
	policy, err := transport.NewPeerPolicy(peer, floor, raw)
	if err != nil {
		return nil, err
	}
	return transport.NewManagedLoopbackClient(target, identity, policy)
}

func readPEM(path string, private bool) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "lab TLS material")
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	const limit = 65536
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 1 || stat.Size > limit ||
		(private && (stat.Mode&0077 != 0 || stat.Uid != uint32(os.Geteuid()))) {
		return nil, errors.Join(errors.New("invalid TLS material permissions or size"), f.Close())
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("TLS material exceeds limit")
	}
	return data, nil
}

func signIdentity(command, caPath, keyPath, requestPath, uri, crlPath, revokePath, statePath string, life time.Duration) error {
	ca, err := readPEM(caPath, false)
	if err != nil {
		return err
	}
	key, err := readPEM(keyPath, true)
	if err != nil {
		return err
	}
	defer clear(key)
	issuer, err := transport.NewLocalIssuer(ca, key)
	if err != nil {
		return err
	}
	now := time.Now().UTC().Truncate(time.Second)
	var result []byte
	if command == "issue-identity" {
		request, err := readPEM(requestPath, false)
		if err != nil {
			return err
		}
		result, err = issuer.Issue(request, uri, now, life)
		if err != nil {
			return err
		}
	} else {
		var previous, revoke []byte
		if crlPath != "" {
			previous, err = readPEM(crlPath, false)
			if err != nil {
				return err
			}
		}
		if revokePath != "" {
			revoke, err = readPEM(revokePath, false)
			if err != nil {
				return err
			}
		}
		if statePath != "" {
			if crlPath != "" {
				return errors.New("issuer state and previous snapshot are mutually exclusive")
			}
			result, err = issuer.PublishRevocations(statePath, revoke, now)
		} else {
			result, err = issuer.Revocations(previous, revoke, now)
		}
		if err != nil {
			return err
		}
	}
	_, err = os.Stdout.Write(result)
	return err
}
