//go:build linux

package main

import (
	"bytes"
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
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/delivery"
	"helios.local/edr/internal/labconfig"
	"helios.local/edr/internal/labrelease"
	"helios.local/edr/internal/spool"
	"helios.local/edr/internal/supervisor"
	"helios.local/edr/internal/transport"
)

var errReleaseWithdrawn = errors.New("release authorization withdrawn")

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
	if len(args) == 2 && args[0] == "prune-history" {
		return pruneHistory(args[1])
	}
	if len(args) == 3 && args[0] == "rotate-service-key" {
		return rotateServiceKey(args[1], args[2])
	}
	if len(args) == 1 && args[0] == "report-service-stop" {
		return reportServiceStop(os.Getenv("SERVICE_RESULT"), os.Stdout)
	}
	if len(args) == 2 && args[0] == "check-service" {
		return checkService(args[1], os.Stdout)
	}
	flags := flag.NewFlagSet("helios-labrelease", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "existing private lab installation root")
	keyPath := flags.String("public-key", "", "trusted raw Ed25519 public key")
	cataloguePath := flags.String("catalogue", "", "operator-signed release catalogue")
	catalogueFloor := flags.Uint64("catalogue-min-revision", 0, "externally protected catalogue minimum revision")
	bundle := flags.String("bundle", "", "signed release bundle directory")
	ticket := flags.String("rollback-ticket", "", "signed rollback document")
	endpoint := flags.String("endpoint-id", "", "approved lab endpoint UUID")
	duration := flags.Duration("duration", 5*time.Second, "bounded collector session")
	historyDir := flags.String("ancestry-history-dir", "", "private encrypted post-ack process history directory")
	spoolDir := flags.String("spool-dir", "", "private persistent spool for systemd supervision")
	spoolRecords := flags.Int("spool-max-records", spool.DefaultRecords, "maximum queued durable events")
	spoolBytes := flags.Int64("spool-max-bytes", spool.DefaultBytes, "maximum queued encrypted payload bytes")
	spoolReserve := flags.Int64("spool-reserve-bytes", 0, "minimum free filesystem space before appending")
	policyFile := flags.String("service-policy", "", "signed service authorization")
	policyPin := flags.String("service-policy-key", "", "raw service operator public key")
	policyState := flags.String("service-policy-state", "", "private policy checkpoint directory")
	policyFloor := flags.Uint64("service-policy-min", 0, "protected minimum service revision")
	var profile supervisor.DurableProfile
	flags.StringVar(&profile.ContainerID, "container-id", "", "operator-attested lowercase container digest")
	flags.StringVar(&profile.ContainerBoot, "container-boot", "", "authorized host boot UUID")
	flags.StringVar(&profile.ContainerScope, "container-cgroup-id", "", "authorized cgroup inode")
	flags.BoolVar(&profile.Seal, "seal-collector", false, "apply collector-only syscall restrictions after attachment")
	flags.BoolVar(&profile.FairQueue, "durable-fair-queue", false, "use bounded 64-line per-process scheduling")
	flags.BoolVar(&profile.MeasureLatency, "durable-latency", false, "measure capture through encrypted spool synchronization")
	flags.BoolVar(&profile.Ancestry, "durable-ancestry", false, "add minimal exec identity to durable lifecycle")
	flags.BoolVar(&profile.ModuleLifecycle, "durable-module-lifecycle", false, "include scoped module lifecycle observations")
	flags.BoolVar(&profile.NamespaceCreation, "durable-namespace-creation", false, "include scoped UTS and network namespace creation")
	flags.BoolVar(&profile.TCPFlow, "durable-tcp-flow", false, "enable scoped outbound TCP state transitions")
	flags.BoolVar(&profile.Evidence, "durable-evidence", false, "enable scoped security evidence")
	flags.BoolVar(&profile.Mutations, "durable-mutations", false, "add regular file operations in the durable mixed cgroup")
	flags.BoolVar(&profile.Sockets, "durable-sockets", false, "add socket activity in the durable mixed cgroup")
	flags.BoolVar(&profile.Context, "durable-context", false, "add credential, mapping and namespace activity in the durable mixed cgroup")
	flags.BoolVar(&profile.Syscalls, "durable-syscall-results", false, "add syscall results in the durable mixed cgroup")
	flags.BoolVar(&profile.Lifecycle, "durable-lifecycle", false, "include host process creation and termination")
	flags.StringVar(&profile.MixedCgroup, "durable-mixed-cgroup", "", "include scoped lab file, network, credential, memory and IPC activity")
	pauseRecovery := flags.Bool("lab-pause-recovery", false, "allow fresh-health recovery after a bounded guest scheduling delay")
	target := flags.String("deliver-to", "", "opt-in HTTPS delivery for the durable service")
	receiverPin := flags.String("private-receiver-sha256", "", "receiver certificate fingerprint for signed private IPv4 delivery")
	peerURI := flags.String("delivery-peer-uri", "", "managed loopback receiver URI")
	var trust transport.EndpointTrust
	flags.StringVar(&trust.Receiver.Directory, "delivery-receiver-trust-dir", "", "private imported signed receiver trust directory")
	flags.Uint64Var(&trust.Receiver.Minimum, "delivery-receiver-trust-min", 0, "minimum signed receiver trust revision")
	flags.StringVar(&trust.IdentityDirectory, "delivery-identity-dir", "", "read authorized replacements from a private endpoint directory")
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
	if *historyDir != "" && (!filepath.IsAbs(*historyDir) || !profile.Ancestry || !profile.Lifecycle || *target == "") {
		return errors.New("history requires durable ancestry and delivery")
	}
	if trust.Receiver.Directory != "" || trust.Receiver.Minimum != 0 {
		if trust.IdentityDirectory == "" || !filepath.IsAbs(trust.Receiver.Directory) || trust.Receiver.Minimum == 0 {
			return errors.New("incomplete receiver trust policy")
		}
	}
	if trust.Directory != "" || trust.Minimum != 0 || trust.IdentityDirectory != "" {
		if !filepath.IsAbs(trust.Directory) || trust.Minimum == 0 || *peerURI == "" || *endpoint == "" {
			return errors.New("incomplete endpoint revocation policy")
		}
		trust.URI = "spiffe://helios.lab/" + *endpoint
	}
	if ((*target != "" || profile.Seal || profile.FairQueue || profile.Ancestry || profile.Evidence || profile.Mutations || profile.Sockets || profile.Context || profile.ModuleLifecycle || profile.NamespaceCreation || profile.TCPFlow || profile.Syscalls || profile.MeasureLatency || profile.Lifecycle || profile.MixedCgroup != "" || customSpoolLimits || *pauseRecovery) && (*spoolDir == "" || flags.Arg(0) != "supervise")) ||
		((*peerURI != "" || *crlFloor != 0) && (*target == "" || *peerURI == "" || *crlFloor == 0)) {
		return errors.New("invalid delivery options")
	}
	if *receiverPin != "" && (*target == "" || *policyFile == "" || *peerURI != "" ||
		trust.Directory != "" || trust.IdentityDirectory != "" || trust.Receiver.Directory != "") {
		return errors.New("private delivery requires signed service policy and static pinned trust")
	}
	key, err := input(*keyPath, 32)
	if err != nil {
		return err
	}
	var lease labconfig.Lease
	var serviceRaw, serviceKey []byte
	var deadline time.Time
	if *policyFile != "" || *policyPin != "" || *policyState != "" || *policyFloor != 0 {
		if flags.Arg(0) != "supervise" || *spoolDir == "" || !profile.Seal || !filepath.IsAbs(*policyFile) || !filepath.IsAbs(*policyPin) {
			return errors.New("signed service requires sealed durable supervision")
		}
		serviceRaw, err = input(*policyFile, labconfig.MaxEnvelope)
		if err != nil {
			return err
		}
		serviceKey, err = input(*policyPin, 32)
		if err != nil {
			return err
		}
		if bytes.Equal(serviceKey, key) {
			return errors.New("separate service policy signer required")
		}
		deadline, err = lease.AdmitService(*policyState, serviceRaw, serviceKey, *endpoint, *policyFloor, args, time.Now())
		if err != nil {
			return err
		}
	}
	if profile.ContainerID != "" || profile.ContainerBoot != "" || profile.ContainerScope != "" {
		profile.PolicyRevision = lease.Revision()
		if profile.ContainerID == "" || profile.PolicyRevision == 0 || profile.CheckBinding() != nil {
			return errors.New("signed container binding required")
		}
	}
	var i *labrelease.Installer
	var catalogue []byte
	if *cataloguePath != "" || *catalogueFloor != 0 {
		if *cataloguePath == "" || *catalogueFloor == 0 {
			return errors.New("incomplete release catalogue policy")
		}
		switch flags.Arg(0) {
		case "install", "rollback", "supervise", "verify":
		default:
			return errors.New("unknown release operation")
		}
		raw, readErr := input(*cataloguePath, labrelease.MaxEnvelope)
		if readErr != nil {
			return readErr
		}
		catalogue = raw
		i, err = labrelease.OpenCatalogued(*root, key, raw, *catalogueFloor, time.Now())
	} else {
		i, err = labrelease.Open(*root, key)
	}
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
		if !deadline.IsZero() && deadline.Before(expiry) {
			expiry = deadline
		}
		if catalogue != nil || serviceRaw != nil {
			// Monitor operator inputs, not the writable installation checkpoint.
			// A replacement must go through the complete admission path again.
			watched, cancel := context.WithCancelCause(ctx)
			ctx = watched
			done := make(chan struct{})
			go func() {
				defer close(done)
				ticker := time.NewTicker(time.Second)
				defer ticker.Stop()
				last := now.Unix()
				for {
					select {
					case <-watched.Done():
						return
					case <-ticker.C:
						var current []byte
						var readErr error
						if catalogue != nil {
							current, readErr = input(*cataloguePath, labrelease.MaxEnvelope)
						}
						if serviceRaw != nil {
							data, e := input(*policyFile, labconfig.MaxEnvelope)
							signer, k := input(*policyPin, 32)
							if e != nil || k != nil || !bytes.Equal(data, serviceRaw) || !bytes.Equal(signer, serviceKey) || lease.Check(time.Now()) != nil || profile.CheckBinding() != nil {
								cancel(errReleaseWithdrawn)
								return
							}
						}
						pin, pinErr := input(*keyPath, 32)
						at := time.Now().Unix()
						if readErr != nil || pinErr != nil || !bytes.Equal(current, catalogue) || !bytes.Equal(pin, key) || at < last || at >= expiry.Unix() {
							cancel(errReleaseWithdrawn)
							return
						}
						last = at
					}
				}
			}()
			defer func() {
				cancel(nil)
				<-done
				if errors.Is(context.Cause(watched), errReleaseWithdrawn) {
					err = errors.Join(err, errReleaseWithdrawn)
				}
			}()
		}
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
			return superviseDurably(ctx, execFile, *endpoint, expiry, *spoolDir, *historyDir, limits, *pauseRecovery, *target, *peerURI, *receiverPin, *crlFloor, trust, profile, notify)
		}
		if !time.Now().Add(*duration * time.Duration(*attempts)).Before(expiry) {
			return errors.New("insufficient release validity")
		}
		ctx, cancel := context.WithDeadline(ctx, expiry)
		defer cancel()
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

func superviseDurably(ctx context.Context, executable *os.File, endpoint string, expiry time.Time, path, historyDir string, limits spool.Limits, pauseRecovery bool, target, peerURI, receiverPin string, crlFloor uint64, trust transport.EndpointTrust, profile supervisor.DurableProfile, notify func(string) error) (err error) {
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if !filepath.IsAbs(credentials) {
		return errors.New("systemd credential directory missing")
	}
	key, err := input(filepath.Join(credentials, "spool.key"), 32)
	if err != nil {
		return err
	}
	defer clear(key)
	started := time.Now()
	inventoryCtx, cancelInventory := context.WithDeadline(ctx, expiry)
	store, err := spool.OpenForEndpoint(inventoryCtx, path, key, limits, endpoint)
	cancelInventory()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	initial := store.Usage()
	if initial.Records > 0 || store.Recovered > 0 {
		// Write the aggregate inventory before capture starts. A subsequent
		// abrupt termination can prevent the normal terminal report.
		reopened := struct {
			Initial   spool.Usage `json:"reopened_spool"`
			Recovered int         `json:"recovered_partial_writes"`
			ElapsedMS int64       `json:"inventory_ms"`
		}{initial, store.Recovered, time.Since(started).Milliseconds()}
		if err := json.NewEncoder(os.Stderr).Encode(reopened); err != nil {
			return err
		}
	}
	reportHealth := func(state, sending string) error {
		capture := "normal"
		if strings.Contains(state, "STATUS=HELIOS capture_loss") {
			capture = "loss"
		}
		pressure, ok := store.Pressure()
		if !ok {
			pressure = "unknown"
		}
		signal, _, _ := strings.Cut(state, "\n")
		return notify(signal + "\nSTATUS=HELIOS " + capture + " " + pressure + " " + sending)
	}
	if target == "" {
		clear(key)
		result, err := supervisor.RunDurable(ctx, executable, endpoint, expiry, store, store.Recovered, pauseRecovery, profile, func(state string) error { return reportHealth(state, "disabled") })
		return errors.Join(err, json.NewEncoder(os.Stdout).Encode(result))
	}
	client, err := deliveryClient(credentials, target, peerURI, receiverPin, crlFloor, trust)
	if err != nil {
		return err
	}
	defer client.Close()
	var history *spool.History
	if historyDir != "" {
		secret, readErr := input(filepath.Join(credentials, "history.key"), 32)
		if readErr != nil {
			return readErr
		}
		defer clear(secret)
		if bytes.Equal(secret, key) {
			return errors.New("history requires an independent credential")
		}
		history, err = spool.OpenHistory(historyDir, secret, endpoint, limits.ReserveBytes)
		clear(secret)
		if err != nil {
			return err
		}
		defer func() { err = errors.Join(err, history.Close()) }()
	}
	clear(key)
	drain := delivery.NewWithHistory(store, client, endpoint, history)
	sendCtx, stopSending := context.WithDeadline(ctx, expiry)
	defer stopSending()
	var finished chan delivery.Receipt
	notifyAndStart := func(state string) error {
		if err := reportHealth(state, drain.State()); err != nil {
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
	receipt.Reconciled = receipt.Blocked == "" && result.Reconciled && result.Durable != nil &&
		receipt.Accepted == receipt.Retired && receipt.Attempts == receipt.Accepted+receipt.Unconfirmed &&
		uint64(initial.Records)+result.Durable.Persisted == receipt.Retired+uint64(receipt.Pending.Records)
	if !receipt.Reconciled {
		err = errors.Join(err, errors.New("unreconciled delivery receipt"))
	}
	return errors.Join(err, json.NewEncoder(os.Stdout).Encode(struct {
		supervisor.Result
		Delivery delivery.Receipt `json:"delivery"`
	}{result, receipt}))
}

// Only systemd-provisioned credentials are visible to the launcher. The
// collector receives neither the credential path nor private descriptors.
type deliverySender interface {
	transport.Sender
	Close()
}

func deliveryClient(credentials, target, peerURI, receiverPin string, crlFloor uint64, trust transport.EndpointTrust) (deliverySender, error) {
	const limit = 65536
	if trust.Receiver.Directory != "" {
		var err error
		trust.Receiver.Key, err = input(filepath.Join(credentials, "delivery-trust.pub"), 32)
		if err != nil {
			return nil, err
		}
		trust.IssuerPEM, err = input(filepath.Join(credentials, "delivery-client-ca.pem"), limit)
		if err != nil {
			return nil, err
		}
		return transport.NewManagedReceiverSender(target, peerURI, crlFloor, trust)
	}
	ca, err := input(filepath.Join(credentials, "delivery-ca.pem"), limit)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid delivery trust roots")
	}
	if trust.IdentityDirectory != "" {
		trust.IssuerPEM, err = input(filepath.Join(credentials, "delivery-client-ca.pem"), limit)
		if err != nil {
			return nil, err
		}
		raw, err := input(filepath.Join(credentials, "delivery-crl.pem"), limit)
		if err != nil {
			return nil, err
		}
		policy, err := transport.NewPeerPolicy(peerURI, crlFloor, raw)
		if err != nil {
			return nil, err
		}
		return transport.NewRotatingSender(target, pool, policy, trust)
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
	if receiverPin != "" {
		return transport.NewPrivateLabClient(target, cfg, receiverPin)
	}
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
