//go:build linux && amd64

package loader

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"helios.local/edr/schema/events"
)

const credentialObjectSHA256 = "985bbb0e64c2eaa82b57865808bfcd728449134e4cdafffbbe884a368d96f4a0"
const credentialRecordSize = 176

func attachCredentials(types *btf.Spec, obj *execObjects, ring uint32, cgroup uint64) (func() error, error) {
	var hook *btf.Func
	if err := types.TypeByName("commit_creds", &hook); err != nil {
		return nil, &StageError{"credential_btf", err}
	}
	proto, ok := hook.Type.(*btf.FuncProto)
	if !ok || len(proto.Params) != 1 {
		return nil, &StageError{"credential_btf", errors.New("incompatible credential commit prototype")}
	}
	ptr, ok := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
	if !ok {
		return nil, &StageError{"credential_btf", errors.New("credential input is not a pointer")}
	}
	cred, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
	if !ok || cred.Name != "cred" {
		return nil, &StageError{"credential_btf", errors.New("incompatible credential input type")}
	}
	if fmt.Sprintf("%x", sha256.Sum256(_CredentialsBytes)) != credentialObjectSHA256 {
		return nil, &StageError{"credential_integrity", errors.New("embedded credential object digest mismatch")}
	}
	spec, err := loadCredentials()
	if err != nil {
		return nil, &StageError{"credential_object", err}
	}
	spec.Maps[credentialsMapEvents].MaxEntries = ring
	if err := spec.Variables[credentialsVarCredentialCgroup].Set(cgroup); err != nil {
		return nil, &StageError{"credential_scope", err}
	}
	var programs credentialsPrograms
	if err := spec.LoadAndAssign(&programs, obj.sharedOptions(types)); err != nil {
		return nil, &StageError{"credential_load", err}
	}
	attached, err := link.AttachTracing(link.TracingOptions{Program: programs.ObserveCredentialCommit})
	if err != nil {
		return nil, cleanup(&StageError{"credential_attach", err}, "credential_program_close", programs.ObserveCredentialCommit.Close())
	}
	return func() error {
		return errors.Join(attached.Close(), programs.ObserveCredentialCommit.Close())
	}, nil
}

type credentialObservation struct {
	monotonic, cgroup, start uint64
	pid                      uint32
	before, next             credentialValues
}

type credentialValues struct {
	uid, gid, euid, egid           uint32
	effective, permitted           uint64
	suid, sgid, fsuid, fsgid       uint32
	ambient, inheritable, bounding uint64
}

func decodeCredentialValues(b []byte) credentialValues {
	return credentialValues{
		suid: binary.LittleEndian.Uint32(b[32:36]), sgid: binary.LittleEndian.Uint32(b[36:40]),
		fsuid: binary.LittleEndian.Uint32(b[40:44]), fsgid: binary.LittleEndian.Uint32(b[44:48]),
		ambient: binary.LittleEndian.Uint64(b[48:56]), inheritable: binary.LittleEndian.Uint64(b[56:64]), bounding: binary.LittleEndian.Uint64(b[64:72]),
		uid: binary.LittleEndian.Uint32(b[:4]), gid: binary.LittleEndian.Uint32(b[4:8]),
		euid: binary.LittleEndian.Uint32(b[8:12]), egid: binary.LittleEndian.Uint32(b[12:16]),
		effective: binary.LittleEndian.Uint64(b[16:24]), permitted: binary.LittleEndian.Uint64(b[24:32]),
	}
}

func decodeCredentials(b []byte, cgroup uint64) (credentialObservation, error) {
	if len(b) != credentialRecordSize || binary.LittleEndian.Uint16(b[28:30]) != 2 ||
		binary.LittleEndian.Uint16(b[30:32]) != credentialRecordSize {
		return credentialObservation{}, errors.New("invalid credential record header")
	}
	o := credentialObservation{
		monotonic: binary.LittleEndian.Uint64(b[:8]),
		cgroup:    binary.LittleEndian.Uint64(b[8:16]),
		start:     binary.LittleEndian.Uint64(b[16:24]),
		pid:       binary.LittleEndian.Uint32(b[24:28]),
		before:    decodeCredentialValues(b[32:104]),
		next:      decodeCredentialValues(b[104:176]),
	}
	if cgroup == 0 || o.cgroup != cgroup || o.pid == 0 || o.pid > math.MaxInt32 || o.before == o.next ||
		o.before.ambient & ^(o.before.permitted&o.before.inheritable) != 0 || o.next.ambient & ^(o.next.permitted&o.next.inheritable) != 0 ||
		o.before.effective & ^o.before.permitted != 0 || o.next.effective & ^o.next.permitted != 0 {
		return credentialObservation{}, errors.New("invalid or out-of-scope credential change")
	}
	return o, nil
}

func (v credentialValues) schema() events.CredentialValues {
	return events.CredentialValues{
		Details: &events.CredentialDetails{SavedUID: &v.suid, SavedGID: &v.sgid, FilesystemUID: &v.fsuid, FilesystemGID: &v.fsgid, Ambient: strconv.FormatUint(v.ambient, 10), Inheritable: strconv.FormatUint(v.inheritable, 10), Bounding: strconv.FormatUint(v.bounding, 10)},
		UID:     &v.uid, GID: &v.gid, EffectiveUID: &v.euid, EffectiveGID: &v.egid,
		EffectiveCaps: strconv.FormatUint(v.effective, 10), PermittedCaps: strconv.FormatUint(v.permitted, 10),
	}
}

func (p profile) normalizeCredentials(o credentialObservation, received time.Time, random io.Reader) (events.Event, uint64, error) {
	e, err := p.newEvent(o.pid, o.monotonic, received, random)
	if err != nil {
		return events.Event{}, 0, err
	}
	e.SchemaVersion = events.ExtendedCredentialVersion
	e.Type, e.Action, e.Outcome, e.Source = "process.credential_commit", "commit_credentials", "observed", events.CredentialSource
	e.Credentials = &events.CredentialTransition{Before: o.before.schema(), Next: o.next.schema()}
	e.Extensions.Linux.CgroupID = strconv.FormatUint(o.cgroup, 10)
	missing := p.setScopedProcess(&e, o.pid, o.start)
	return e, missing, nil
}
