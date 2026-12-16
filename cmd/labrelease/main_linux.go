//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/labrelease"
	"helios.local/edr/internal/supervisor"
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
	flags := flag.NewFlagSet("helios-labrelease", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "existing private lab installation root")
	keyPath := flags.String("public-key", "", "trusted raw Ed25519 public key")
	bundle := flags.String("bundle", "", "signed release bundle directory")
	ticket := flags.String("rollback-ticket", "", "signed rollback document")
	endpoint := flags.String("endpoint-id", "", "approved lab endpoint UUID")
	duration := flags.Duration("duration", 5*time.Second, "bounded collector session")
	attempts := flags.Int("attempts", 1, "maximum supervised starts")
	systemdNotify := flags.Bool("systemd-notify", false, "report verified readiness and watchdog heartbeats to systemd")
	dropCapabilities := flags.Bool("drop-collector-capabilities", false, "require the active release to drop collector capabilities after attachment")
	if err := flags.Parse(args); err != nil || flags.NArg() != 1 {
		return errors.New("invalid command")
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
		execFile, e := i.OpenActiveAgent(now)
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
