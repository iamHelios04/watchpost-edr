//go:build linux

package main

import (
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
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/delivery"
	"helios.local/edr/internal/labrelease"
	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/supervisor"
	"helios.local/edr/internal/transport"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		// Acceptance results exclude local paths and untrusted data.
		fmt.Fprintln(os.Stderr, "release operation failed")
		os.Exit(1)
	}
}

func input(path string, limit int64) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "release-input")
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return nil, errors.Join(errors.New("invalid release input"), err, f.Close())
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if e := errors.Join(err, f.Close()); e != nil {
		return nil, e
	}
	if int64(len(data)) != info.Size() {
		return nil, errors.New("release input changed")
	}
	return data, nil
}

func run(args []string) (err error) {
	if len(args) == 2 && args[0] == "check-service" {
		return checkService(args[1], os.Stdout)
	}
	flags := flag.NewFlagSet("helios-labrelease", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "existing private lab installation root")
	keyPath := flags.String("public-key", "", "trusted raw Ed25519 public key")
	bundle := flags.String("bundle", "", "signed release bundle directory")
	ticket := flags.String("rollback-ticket", "", "signed rollback document")
	endpoint := flags.String("endpoint-id", "", "approved lab endpoint UUID")
	duration := flags.Duration("duration", 5*time.Second, "bounded collector session")
	spoolDir := flags.String("spool-dir", "", "private persistent spool for systemd supervision")
	spoolRecords := flags.Int("spool-max-records", spool.DefaultRecords, "maximum queued durable events")
	spoolBytes := flags.Int64("spool-max-bytes", spool.DefaultBytes, "maximum queued encrypted payload bytes")
	spoolReserve := flags.Int64("spool-reserve-bytes", 0, "minimum free filesystem space before appending")
	var profile supervisor.DurableProfile
	flags.BoolVar(&profile.MeasureLatency, "durable-latency", false, "measure capture through encrypted spool synchronization")
	flags.BoolVar(&profile.Ancestry, "durable-ancestry", false, "add minimal exec identity to durable lifecycle")
	flags.BoolVar(&profile.Syscalls, "durable-syscall-results", false, "add syscall results in the durable mixed cgroup")
	flags.BoolVar(&profile.Lifecycle, "durable-lifecycle", false, "include host process creation and termination")
	flags.StringVar(&profile.MixedCgroup, "durable-mixed-cgroup", "", "include scoped lab file, network, credential, memory and IPC activity")
	pauseRecovery := flags.Bool("lab-pause-recovery", false, "allow fresh-health recovery after a bounded guest scheduling delay")
	target := flags.String("deliver-to", "", "opt-in loopback HTTPS delivery for the durable service")
	peerURI := flags.String("delivery-peer-uri", "", "managed loopback receiver URI")
	var trust transport.EndpointTrust
	flags.StringVar(&trust.Directory, "delivery-client-crl-dir", "", "private imported endpoint CRL directory")
	flags.Uint64Var(&trust.Minimum, "delivery-client-crl-floor", 0, "minimum endpoint CRL revision")
	crlFloor := flags.Uint64("delivery-crl-floor", 0, "minimum receiver CRL revision")
	attempts := flags.Int("attempts", 1, "maximum supervised starts")
	systemdNotify := flags.Bool("systemd-notify", false, "report verified readiness and watchdog heartbeats to systemd")
	dropCapabilities := flags.Bool("drop-collector-capabilities", false, "require the active release to drop collector capabilities after attachment")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 {
		return errors.New("invalid command")
	}
	customSpoolLimits := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "spool-max-records", "spool-max-bytes", "spool-reserve-bytes":
			customSpoolLimits = true
		}
	})
	if trust.Directory != "" || trust.Minimum != 0 {
		if !filepath.IsAbs(trust.Directory) || trust.Minimum == 0 || *peerURI == "" || *endpoint == "" {
			return errors.New("incomplete endpoint revocation policy")
		}
		trust.URI = "spiffe://helios.lab/" + *endpoint
	}
	if ((*target != "" || profile.Ancestry || profile.Syscalls || profile.MeasureLatency || profile.Lifecycle || profile.MixedCgroup != "" || customSpoolLimits || *pauseRecovery) && (*spoolDir == "" || flags.Arg(0) != "supervise")) ||
		((*peerURI != "" || *crlFloor != 0) && (*target == "" || *peerURI == "" || *crlFloor == 0)) {
		return errors.New("invalid delivery options")
	}
	key, err := input(*keyPath, 32)
	if err != nil {
		return err
	}
	i, err := labrelease.Open(*root, key)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, i.Close()) }()
	now := time.Now()
	switch flags.Arg(0) {
	case "install":
		err = i.Install(*bundle, now)
	case "rollback":
		var raw []byte
		raw, err = input(*ticket, labrelease.MaxEnvelope)
		if err == nil {
			err = i.Rollback(raw, now)
		}
	case "supervise":
		execFile, expiry, e := i.OpenActiveAgent(now)
		if e != nil {
			return e
		}
		defer execFile.Close()
		ctx, stop := signal.NotifyContext(context.Background(), unix.SIGINT, unix.SIGTERM)
		defer stop()
		var notify func(string) error
		if *systemdNotify {
			notify, err = supervisor.SystemdNotifier(os.Getenv("NOTIFY_SOCKET"))
			if err != nil {
				return err
			}
		}
		if *spoolDir != "" {
			if !*dropCapabilities || notify == nil || *attempts != 1 || *duration != 5*time.Second ||
				(*pauseRecovery && !pauseWatchdogConfigured(os.Getenv("WATCHDOG_USEC"))) {
				return errors.New("invalid durable service options")
			}
			limits := spool.Limits{Records: *spoolRecords, Bytes: *spoolBytes, ReserveBytes: *spoolReserve, Age: 7 * 24 * time.Hour}
			return superviseDurably(ctx, execFile, *endpoint, expiry, *spoolDir, limits, *pauseRecovery, *target, *peerURI, *crlFloor, trust, profile, notify)
		}
		result, err := supervisor.Run(ctx, execFile, *endpoint, *duration, *attempts, *dropCapabilities, notify)
		return errors.Join(err, json.NewEncoder(os.Stdout).Encode(result))
	case "verify":
	default:
		return errors.New("unknown release operation")
	}
	if err != nil {
		return err
	}
	state, err := i.VerifyActive(now)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(state)
}

func pauseWatchdogConfigured(raw string) bool {
	micros, err := strconv.ParseUint(raw, 10, 64)
	return err == nil && micros >= uint64(supervisor.MinimumPauseWatchdog/time.Microsecond)
}

func superviseDurably(ctx context.Context, executable *os.File, endpoint string, expiry time.Time, path string, limits spool.Limits, pauseRecovery bool, target, peerURI string, crlFloor uint64, trust transport.EndpointTrust, profile supervisor.DurableProfile, notify func(string) error) (err error) {
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(credentials) {
		return errors.New("systemd credential directory missing")
	}
	key, err := input(filepath.Join(credentials, "spool.key"), 32)
	if err != nil {
		return err
	}
	store, err := spool.Open(path, key, limits)
	clear(key)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if target == "" {
		result, err := supervisor.RunDurable(ctx, executable, endpoint, expiry, store, store.Recovered, pauseRecovery, profile, notify)
		return errors.Join(err, json.NewEncoder(os.Stdout).Encode(result))
	}
	client, err := deliveryClient(credentials, target, peerURI, crlFloor, trust)
	if err != nil {
		return err
	}
	defer client.Close()
	drain := delivery.New(store, client, endpoint)
	initial := store.Usage()
	sendCtx, stopSending := context.WithCancel(context.WithoutCancel(ctx))
	defer stopSending()
	var finished chan delivery.Receipt
	notifyAndStart := func(state string) error {
		if err := notify(state); err != nil {
			return err
		}
		if state == "READY=1" {
			finished = make(chan delivery.Receipt, 1)
			go func() {
				r := drain.Run(sendCtx)
				if r.Blocked != "" {
					fmt.Fprintf(os.Stderr, "{\"delivery_blocked\":%q}\n", r.Blocked)
				}
				finished <- r
			}()
		}
		return nil
	}
	result, err := supervisor.RunDurable(ctx, executable, endpoint, expiry, drain, store.Recovered, pauseRecovery, profile, notifyAndStart)
	stopSending()
	var receipt delivery.Receipt
	if finished != nil {
		receipt = <-finished
	}
	receipt.Initial = initial
	receipt.Pending = store.Usage()
	receipt.Reconciled = result.Reconciled && result.Durable != nil &&
		receipt.Accepted == receipt.Retired && receipt.Attempts == receipt.Accepted+receipt.Unconfirmed &&
		uint64(initial.Records)+result.Durable.Persisted == receipt.Retired+uint64(receipt.Pending.Records)
	return errors.Join(err, json.NewEncoder(os.Stdout).Encode(struct {
		supervisor.Result
		Delivery delivery.Receipt `json:"delivery"`
	}{result, receipt}))
}

// Only systemd-provisioned credentials are visible to the launcher. The
// collector receives neither the credential path nor private descriptors.
func deliveryClient(credentials, target, peerURI string, crlFloor uint64, trust transport.EndpointTrust) (*transport.Client, error) {
	const limit = 65536
	ca, err := input(filepath.Join(credentials, "delivery-ca.pem"), limit)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid delivery trust roots")
	}
	cert, err := input(filepath.Join(credentials, "delivery-cert.pem"), limit)
	if err != nil {
		return nil, err
	}
	key, err := input(filepath.Join(credentials, "delivery-key.pem"), limit)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(cert, key)
	clear(key)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}
	if peerURI == "" {
		return transport.NewLoopbackClient(target, cfg)
	}
	raw, err := input(filepath.Join(credentials, "delivery-crl.pem"), limit)
	if err != nil {
		return nil, err
	}
	policy, err := transport.NewPeerPolicy(peerURI, crlFloor, raw)
	if err != nil {
		return nil, err
	}
	if trust.Directory != "" {
		trust.IssuerPEM, err = input(filepath.Join(credentials, "delivery-client-ca.pem"), limit)
		if err != nil {
			return nil, err
		}
		return transport.NewLiveLoopbackClient(target, cfg, policy, trust)
	}
	return transport.NewManagedLoopbackClient(target, cfg, policy)
}
