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
	dir := flags.String("directory", "", "existing private spool directory")
	keyFD := flags.Int("key-fd", -1, "inherited pipe carrying 32 key bytes")
	maxBytes := flags.Int64("max-bytes", 1<<20, "ciphertext byte budget")
	maxRecords := flags.Int("max-records", 256, "record count budget")
	maxAge := flags.Duration("max-age", time.Hour, "maximum age for replay")
	target := flags.String("target", "", "loopback HTTPS event endpoint")
	cert := flags.String("tls-cert", "", "lab client certificate PEM")
	private := flags.String("tls-key", "", "private lab client key PEM")
	ca := flags.String("tls-ca", "", "lab receiver trust roots PEM")
	peer := flags.String("tls-peer-uri", "", "expected peer URI SAN in managed mode")
	crl := flags.String("tls-crl", "", "numbered full issuer CRLs in managed mode")
	crlFloor := flags.Uint64("tls-min-crl", 0, "operator-supplied CRL number floor")
	if err := flags.Parse(args); err != nil || *dir == "" || flags.NArg() < 1 || flags.NArg() > 2 || *keyFD < 3 {
		return errors.New("invalid spool arguments")
	}
	command := flags.Arg(0)
	if command == "ack" {
		if flags.NArg() != 2 || !events.ValidUUID(flags.Arg(1)) {
			return errors.New("invalid acknowledgment")
		}
	} else if (command != "put" && command != "replay" && command != "expire" && command != "send") || flags.NArg() != 1 {
		return errors.New("invalid spool command")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(*keyFD, &stat); err != nil {
		return err
	}
	mode, err := unix.FcntlInt(uintptr(*keyFD), unix.F_GETFL, 0)
	if err != nil {
		return err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFIFO || mode&unix.O_ACCMODE != unix.O_RDONLY {
		return errors.New("spool key must arrive on a dedicated read-only pipe")
	}
	unix.CloseOnExec(*keyFD)
	f := os.NewFile(uintptr(*keyFD), "key-pipe")
	var key [32]byte
	_, readErr := io.ReadFull(f, key[:])
	if err := errors.Join(readErr, f.Close()); err != nil {
		clear(key[:])
		return err
	}
	s, err := spool.Open(*dir, key[:], spool.Limits{Records: *maxRecords, Bytes: *maxBytes, Age: *maxAge})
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
	case "replay":
		err = s.Replay(time.Now(), func(line []byte) error {
			if _, err := os.Stdout.Write(line); err != nil {
				return err
			}
			count++
			return nil
		})
	case "send":
		client, e := labTransport(*target, *cert, *private, *ca, *peer, *crl, *crlFloor)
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
	return json.NewEncoder(os.Stderr).Encode(struct {
		State     string `json:"state"`
		Records   int    `json:"records"`
		Recovered int    `json:"recovered_partial_writes"`
	}{"complete", count, s.Recovered})
}

func labTransport(target, certPath, keyPath, caPath, peer, crl string, floor uint64) (*transport.Client, error) {
	cert, err := readPEM(certPath, false)
	if err != nil {
		return nil, err
	}
	key, err := readPEM(keyPath, true)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("invalid client identity")
	}
	root, err := readPEM(caPath, false)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(root) {
		return nil, errors.New("invalid receiver trust roots")
	}
	identity := &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool}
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
