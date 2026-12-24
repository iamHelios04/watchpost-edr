//go:build linux

package main

import (
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"helios.local/edr/internal/labconfig"
	"helios.local/edr/sensors/linux/loader"
)

func readConfigurationPipe(fd, limit int) ([]byte, error) {
	if fd < 3 {
		return nil, errors.New("missing configuration pipe")
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return nil, err
	}
	mode, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFIFO || mode&unix.O_ACCMODE != unix.O_RDONLY {
		return nil, errors.New("expected a read-only configuration pipe")
	}
	unix.CloseOnExec(fd)
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "configuration-pipe")
	if err := f.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(limit+1)))
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, err
	}
	if len(b) > limit {
		return nil, errors.New("configuration pipe exceeds limit")
	}
	return b, nil
}

func signedConfig(configFD, keyFD int, endpoint string, sequence uint64, now time.Time, stateDir string, revision uint64, install bool) (loader.Config, time.Time, error) {
	return loadSignedConfig(configFD, keyFD, endpoint, sequence, now, stateDir, revision, install, new(labconfig.Lease))
}

func loadSignedConfig(configFD, keyFD int, endpoint string, sequence uint64, now time.Time, stateDir string, revision uint64, install bool, lease *labconfig.Lease) (loader.Config, time.Time, error) {
	if configFD == keyFD {
		return loader.Config{}, time.Time{}, errors.New("configuration and trust pipes must be distinct")
	}
	var configStat, keyStat unix.Stat_t
	if err := errors.Join(unix.Fstat(configFD, &configStat), unix.Fstat(keyFD, &keyStat)); err != nil {
		return loader.Config{}, time.Time{}, err
	}
	if configStat.Ino == keyStat.Ino && configStat.Dev == keyStat.Dev {
		return loader.Config{}, time.Time{}, errors.New("configuration and trust pipes must be distinct")
	}
	key, err := readConfigurationPipe(keyFD, ed25519.PublicKeySize)
	if err != nil {
		return loader.Config{}, time.Time{}, err
	}
	envelope, err := readConfigurationPipe(configFD, labconfig.MaxEnvelope)
	if err != nil {
		return loader.Config{}, time.Time{}, err
	}
	if install {
		if stateDir == "" || sequence != 0 || revision != 0 {
			return loader.Config{}, time.Time{}, errors.New("invalid authority update options")
		}
		return loader.Config{}, time.Time{}, labconfig.InstallAuthority(stateDir, envelope, key, endpoint, "linux/amd64", now)
	}
	if revision > 0 && stateDir == "" {
		return loader.Config{}, time.Time{}, errors.New("authority state required")
	}
	var s labconfig.Settings
	if stateDir != "" {
		s, err = lease.Verify(stateDir, envelope, key, endpoint, "linux/amd64", sequence, revision, now)
	} else {
		s, err = labconfig.Verify(envelope, key, endpoint, "linux/amd64", sequence, now)
	}
	if err != nil {
		return loader.Config{}, time.Time{}, err
	}
	deadline := now.Add(time.Duration(s.DurationSeconds) * time.Second)
	if expiry := time.Unix(s.Expires, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	return loader.Config{EndpointID: s.Endpoint, Ancestry: s.Ancestry, EvidenceCgroup: s.Evidence, TCPFlowCgroup: s.TCPFlow, MutationCgroup: s.Mutations, SocketCgroup: s.Sockets, ContextCgroup: s.Context, SyscallCgroup: s.Syscalls, Details: s.Details, Lifecycle: s.Lifecycle,
		RingBytes: s.RingBytes, QueueDepth: s.QueueDepth, FairQueue: s.FairQueue, HealthInterval: time.Duration(s.HealthSeconds) * time.Second,
		FileCgroup: s.File, FileIO: s.FileIO, NetworkCgroup: s.Network, NetworkResults: s.NetworkResults, CredentialCgroup: s.Credential, MemoryCgroup: s.Memory,
		IPCCgroup: s.IPC, NamespaceCgroup: s.Namespace, ModuleCgroup: s.Module, NetNSCgroup: s.NetNS, PipeCgroup: s.Pipe}, deadline, nil
}
