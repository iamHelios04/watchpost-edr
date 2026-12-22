//go:build linux

// Package labrelease verifies and activates signed bundles under a private lab root.
package labrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const maxArtifact = 16 << 20
const maxReleaseDirectories = 8
const MaxEnvelope = 8192
const manifestDomain = "HELIOS lab release v1\x00"
const rollbackDomain = "HELIOS lab rollback v1\x00"
const audience = "linux/amd64/lab"

var releaseID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
var digestID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var artifactNames = [...]string{"helios-agent", "helios-labspool"}

type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type Manifest struct {
	Audience string            `json:"audience"`
	ID       string            `json:"release"`
	Sequence uint64            `json:"sequence"`
	Expires  int64             `json:"expires"`
	Digests  map[string]string `json:"sha256"`
}

type Rollback struct {
	Audience string `json:"audience"`
	From     string `json:"from"`
	To       string `json:"to"`
	Sequence uint64 `json:"sequence"`
	Expires  int64  `json:"expires"`
}

type State struct {
	Active    string `json:"active"`
	Previous  string `json:"previous,omitempty"`
	HighWater uint64 `json:"high_water"`
}

func canonical(raw []byte, dst any) bool {
	if err := json.Unmarshal(raw, dst); err != nil {
		return false
	}
	normal, err := json.Marshal(dst)
	return err == nil && bytes.Equal(raw, normal)
}

func verify(raw, key []byte, domain string, dst any) error {
	var e Envelope
	if len(raw) > MaxEnvelope || len(key) != ed25519.PublicKeySize ||
		!canonical(bytes.TrimSuffix(raw, []byte("\n")), &e) ||
		!ed25519.Verify(key, append([]byte(domain), e.Payload...), e.Signature) ||
		!canonical(e.Payload, dst) {
		return errors.New("invalid signed release document")
	}
	return nil
}

func manifest(raw, key []byte, now time.Time) (Manifest, error) {
	var m Manifest
	if err := verify(raw, key, manifestDomain, &m); err != nil {
		return m, err
	}
	if m.Audience != audience || !releaseID.MatchString(m.ID) || m.Sequence == 0 ||
		m.Expires <= now.Unix() || len(m.Digests) != len(artifactNames) {
		return m, errors.New("invalid release identity, scope, expiry or artifact set")
	}
	for _, name := range artifactNames {
		if !digestID.MatchString(m.Digests[name]) {
			return m, errors.New("invalid release artifact digest")
		}
	}
	return m, nil
}

type Installer struct {
	catalogue *Catalogue
	root      *os.Root
	dir       *os.File
	key       ed25519.PublicKey
}

func Open(path string, key ed25519.PublicKey) (*Installer, error) {
	i, err := openInstaller(path, key)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{catalogueFile, catalogueStage} {
		if _, err := i.root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, errors.Join(errors.New("catalogue required"), err, i.Close())
		}
	}
	return i, nil
}

func openInstaller(path string, key ed25519.PublicKey) (_ *Installer, err error) {
	if runtime.GOARCH != "amd64" || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("unsupported release platform or missing public key")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	i := &Installer{root: r, key: bytes.Clone(key)}
	defer func() {
		if err != nil {
			err = errors.Join(err, i.Close())
		}
	}()
	i.dir, err = r.Open(".")
	if err != nil {
		return nil, err
	}
	info, err := i.dir.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0700 {
		return nil, errors.New("lab root must be private and owned by the caller")
	}
	if err = unix.Flock(int(i.dir.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	return i, nil
}

func (i *Installer) Close() error {
	var err error
	if i.dir != nil {
		err = i.dir.Close()
		i.dir = nil
	}
	if i.root != nil {
		err = errors.Join(err, i.root.Close())
		i.root = nil
	}
	return err
}

func read(root *os.Root, path string, bound int64) ([]byte, error) {
	f, err := root.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() < 1 || stat.Size() > bound {
		return nil, errors.Join(errors.New("invalid release file type or size"), err, f.Close())
	}
	data, e := io.ReadAll(io.LimitReader(f, bound+1))
	err = errors.Join(e, f.Close())
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != stat.Size() {
		return nil, errors.New("release file changed during read")
	}
	return data, nil
}

func (i *Installer) Status() (State, error) {
	var state State
	b, err := read(i.root, "state.json", 1024)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if !canonical(b, &state) || !releaseID.MatchString(state.Active) || state.HighWater == 0 ||
		(state.Previous != "" && (!releaseID.MatchString(state.Previous) || state.Previous == state.Active)) {
		return State{}, errors.New("invalid activation state")
	}
	return state, nil
}

func write(root *os.Root, name string, data []byte, mode os.FileMode) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

func (i *Installer) activate(state State) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	// A leftover private scratch file is never activation evidence.
	if err = i.root.Remove(".next-state"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = write(i.root, ".next-state", data, 0600); err != nil {
		return err
	}
	if err = i.root.Rename(".next-state", "state.json"); err != nil {
		return err
	}
	return i.dir.Sync()
}

func checkedArtifact(root *os.Root, name, want string) ([]byte, error) {
	data, err := read(root, name, maxArtifact)
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(data)) != want {
		return nil, errors.New("release artifact digest mismatch")
	}
	return data, nil
}

const stageName = ".staged-release"

// discardStage only removes recognized installer outputs. The state file is
// never touched during recovery of a partial stage.
func (i *Installer) discardStage() error {
	info, err := i.root.Lstat(stageName)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("invalid interrupted stage")
	}
	stage, err := i.root.OpenRoot(stageName)
	if err != nil {
		return err
	}
	var cleanupErr error
	for _, name := range [...]string{"release.json", artifactNames[0], artifactNames[1]} {
		if err := stage.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErr = errors.Join(cleanupErr, err)
		}
	}
	if err := errors.Join(cleanupErr, stage.Close()); err != nil {
		return err
	}
	if err := i.root.Remove(stageName); err != nil {
		return err
	}
	return i.dir.Sync()
}

// Install verifies all artifacts before switching the active release. A failed
// stage never changes the active pointer. System paths are not used.
func (i *Installer) Install(bundle string, now time.Time) error {
	if err := i.discardStage(); err != nil {
		return err
	}
	inventory, err := i.root.Open(".")
	if err != nil {
		return err
	}
	names, scanErr := inventory.Readdirnames(maxReleaseDirectories + 5)
	if errors.Is(scanErr, io.EOF) {
		scanErr = nil
	}
	if err := errors.Join(scanErr, inventory.Close()); err != nil {
		return err
	}
	count := 0
	for _, name := range names {
		switch {
		case strings.HasPrefix(name, "release-"):
			count++
		case name == "state.json", name == ".next-state", name == catalogueFile, name == catalogueStage:
		default:
			return errors.New("unexpected installation root entry")
		}
	}
	root, err := os.OpenRoot(bundle)
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := read(root, "release.json", MaxEnvelope)
	if err != nil {
		return err
	}
	m, err := i.approvedManifest(raw, now)
	if err != nil {
		return err
	}
	state, err := i.Status()
	if err != nil {
		return err
	}
	if m.Sequence <= state.HighWater || m.ID == state.Active || m.ID == state.Previous {
		return errors.New("release sequence did not advance")
	}
	var artifacts [len(artifactNames)][]byte
	for n, name := range artifactNames {
		artifacts[n], err = checkedArtifact(root, name, m.Digests[name])
		if err != nil {
			return err
		}
	}
	target := "release-" + m.ID
	next := State{Active: m.ID, Previous: state.Active, HighWater: m.Sequence}
	if _, err := i.root.Lstat(target); err == nil {
		// A crash can leave a fully staged release before activation.
		// Only the identical signed release may resume this transaction.
		existing, err := read(i.root, target+"/release.json", MaxEnvelope)
		if err != nil || !bytes.Equal(raw, existing) {
			return errors.Join(errors.New("release identity already staged"), err)
		}
		if err := i.verifyInstalled(m.ID, now); err != nil {
			return err
		}
		return i.activate(next)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if count >= maxReleaseDirectories {
		return errors.New("lab release directory quota reached")
	}
	if err = i.root.Mkdir(stageName, 0700); err != nil {
		return err
	}
	version, err := i.root.OpenRoot(stageName)
	if err != nil {
		return err
	}
	defer version.Close()
	for n, name := range artifactNames {
		if err = write(version, name, artifacts[n], 0500); err != nil {
			return err
		}
	}
	if err = write(version, "release.json", raw, 0600); err != nil {
		return err
	}
	dir, err := version.Open(".")
	if err != nil {
		return err
	}
	if err = errors.Join(dir.Sync(), dir.Close()); err != nil {
		return err
	}
	if err = i.root.Rename(stageName, target); err != nil {
		return err
	}
	if err = i.dir.Sync(); err != nil {
		return err
	}
	return i.activate(next)
}

func (i *Installer) VerifyActive(now time.Time) (State, error) {
	state, err := i.Status()
	if err != nil {
		return state, err
	}
	if state.Active == "" {
		return state, errors.New("no active release")
	}
	return state, i.verifyInstalled(state.Active, now)
}

func (i *Installer) verifyInstalled(id string, now time.Time) error {
	if !releaseID.MatchString(id) || strings.Contains(id, "/") {
		return errors.New("invalid installed release")
	}
	root, err := i.root.OpenRoot("release-" + id)
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := read(root, "release.json", MaxEnvelope)
	if err != nil {
		return err
	}
	m, err := i.approvedManifest(raw, now)
	if err != nil {
		return err
	}
	if m.ID != id {
		return errors.New("installed manifest does not match activation state")
	}
	for _, name := range artifactNames {
		if _, err := checkedArtifact(root, name, m.Digests[name]); err != nil {
			return err
		}
	}
	return nil
}

func (i *Installer) Rollback(raw []byte, now time.Time) error {
	var ticket Rollback
	rollbackKey := i.key
	if i.catalogue != nil {
		rollbackKey = i.catalogue.RollbackKey
	}
	if err := verify(raw, rollbackKey, rollbackDomain, &ticket); err != nil {
		return err
	}
	state, err := i.Status()
	if err != nil {
		return err
	}
	if ticket.Audience != audience || state.Previous == "" || ticket.From != state.Active ||
		ticket.To != state.Previous || ticket.Expires <= now.Unix() || ticket.Sequence <= state.HighWater {
		return errors.New("rollback is outside signed scope or sequence")
	}
	if err := i.verifyInstalled(ticket.To, now); err != nil {
		return err
	}
	return i.activate(State{Active: ticket.To, Previous: ticket.From, HighWater: ticket.Sequence})
}

// OpenActiveAgent returns a verified descriptor for exec without a path re-open and its signed expiry.
func (i *Installer) OpenActiveAgent(now time.Time) (*os.File, time.Time, error) {
	state, err := i.VerifyActive(now)
	if err != nil {
		return nil, time.Time{}, err
	}
	root, err := i.root.OpenRoot("release-" + state.Active)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer root.Close()
	raw, err := read(root, "release.json", MaxEnvelope)
	if err != nil {
		return nil, time.Time{}, err
	}
	m, err := i.approvedManifest(raw, now)
	if err != nil || m.ID != state.Active {
		return nil, time.Time{}, errors.New("active release manifest changed")
	}
	f, err := root.OpenFile("helios-agent", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, time.Time{}, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxArtifact {
		return nil, time.Time{}, errors.Join(errors.New("invalid active executable"), err, f.Close())
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, maxArtifact+1))
	if err != nil || n != st.Size() || fmt.Sprintf("%x", hash.Sum(nil)) != m.Digests["helios-agent"] {
		return nil, time.Time{}, errors.Join(errors.New("active executable digest mismatch"), err, f.Close())
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, time.Time{}, errors.Join(err, f.Close())
	}
	return f, time.Unix(m.Expires, 0), nil
}
