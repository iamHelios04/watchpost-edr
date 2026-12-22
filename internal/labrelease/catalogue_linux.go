package labrelease

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"time"
)

const catalogueDomain = "HELIOS lab release catalogue v1\x00"
const catalogueFile = "catalogue.json"
const catalogueStage = ".next-catalogue"

type CatalogueEntry struct {
	Release        string `json:"release"`
	Sequence       uint64 `json:"sequence"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Signer         []byte `json:"signer"`
}
type Catalogue struct {
	Audience    string           `json:"audience"`
	Revision    uint64           `json:"revision"`
	NotBefore   int64            `json:"not_before"`
	Expires     int64            `json:"expires"`
	RollbackKey []byte           `json:"rollback_key"`
	Entries     []CatalogueEntry `json:"entries"`
}

func (i *Installer) parseCatalogue(raw []byte) (*Catalogue, error) {
	var c Catalogue
	if err := verify(raw, i.key, catalogueDomain, &c); err != nil {
		return nil, err
	}
	if c.Audience != audience || c.Revision == 0 || c.NotBefore <= 0 || c.Expires <= c.NotBefore ||
		len(c.RollbackKey) != ed25519.PublicKeySize || bytes.Equal(c.RollbackKey, i.key) ||
		c.Entries == nil || len(c.Entries) > maxReleaseDirectories {
		return nil, errors.New("invalid catalogue scope")
	}
	ids := map[string]bool{}
	sequences := map[uint64]bool{}
	for _, e := range c.Entries {
		if !releaseID.MatchString(e.Release) || e.Sequence == 0 || !digestID.MatchString(e.ManifestSHA256) ||
			len(e.Signer) != ed25519.PublicKeySize || bytes.Equal(e.Signer, i.key) || bytes.Equal(e.Signer, c.RollbackKey) ||
			ids[e.Release] || sequences[e.Sequence] {
			return nil, errors.New("ambiguous or invalid catalogue entry")
		}
		ids[e.Release], sequences[e.Sequence] = true, true
	}
	return &c, nil
}

// OpenCatalogued requires a protected minimum on every invocation. Missing
// policy is fatal. Legacy Open refuses a root carrying a catalogue.
func OpenCatalogued(path string, root ed25519.PublicKey, raw []byte, minimum uint64, now time.Time) (*Installer, error) {
	i, err := openInstaller(path, root)
	if err != nil {
		return nil, err
	}
	if err := i.authorizeCatalogue(raw, minimum, now); err != nil {
		return nil, errors.Join(err, i.Close())
	}
	return i, nil
}

func (i *Installer) authorizeCatalogue(raw []byte, minimum uint64, now time.Time) error {
	if minimum == 0 {
		return errors.New("missing catalogue floor")
	}
	c, err := i.parseCatalogue(raw)
	if err != nil {
		return err
	}
	if c.Revision < minimum || now.Unix() < c.NotBefore || now.Unix() >= c.Expires {
		return errors.New("stale or premature catalogue")
	}
	prior, err := read(i.root, catalogueFile, MaxEnvelope)
	if err == nil {
		old, err := i.parseCatalogue(prior)
		if err != nil {
			return err
		}
		if c.Revision < old.Revision || c.NotBefore < old.NotBefore {
			return errors.New("catalogue rollback")
		}
		if c.Revision == old.Revision {
			if !bytes.Equal(bytes.TrimSuffix(raw, []byte("\n")), bytes.TrimSuffix(prior, []byte("\n"))) {
				return errors.New("conflicting catalogue revision")
			}
			i.catalogue = c
			return i.dir.Sync()
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A newer valid revocation remains binding even if the selected release
	// is denied or the next installation is interrupted.
	if err := i.root.Remove(catalogueStage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := write(i.root, catalogueStage, raw, 0600); err != nil {
		return err
	}
	if err := i.root.Rename(catalogueStage, catalogueFile); err != nil {
		return err
	}
	if err := i.dir.Sync(); err != nil {
		return err
	}
	i.catalogue = c
	return nil
}

func (i *Installer) approvedManifest(raw []byte, now time.Time) (Manifest, error) {
	if i.catalogue == nil {
		return manifest(raw, i.key, now)
	}
	c := i.catalogue
	if now.Unix() < c.NotBefore || now.Unix() >= c.Expires {
		return Manifest{}, errors.New("catalogue outside validity")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	for _, entry := range c.Entries {
		if entry.ManifestSHA256 != digest {
			continue
		}
		m, err := manifest(raw, entry.Signer, now)
		if err != nil || m.ID != entry.Release || m.Sequence != entry.Sequence {
			return Manifest{}, errors.New("manifest outside signed catalogue")
		}
		m.Expires = min(m.Expires, c.Expires)
		return m, nil
	}
	return Manifest{}, errors.New("unapproved release manifest")
}
