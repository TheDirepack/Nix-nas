package nasstate

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
	"github.com/TheDirepack/Nix-nas/go/internal/stateio"
)

// Entry records one authority in a bundle manifest.
type Entry struct {
	Name             AuthorityName `json:"name"`
	Source           string        `json:"source"`
	Kind             Kind          `json:"kind"`
	Sensitive        bool          `json:"sensitive"`
	Status           Status        `json:"status"`
	Payload          *MemberName   `json:"payload"`
	Digest           *Digest       `json:"digest"`
	ComparisonDigest *Digest       `json:"comparisonDigest"`
}

var entryKeys = []string{"name", "source", "kind", "sensitive", "status", "payload", "digest", "comparisonDigest"}

// Manifest is the signed description of a state bundle.
type Manifest struct {
	SchemaVersion       int           `json:"schemaVersion"`
	RegistryVersion     int           `json:"registryVersion"`
	RegistryDigest      Digest        `json:"registryDigest"`
	ProducerVersion     string        `json:"producerVersion"`
	SourceRevision      string        `json:"sourceRevision"`
	CreatedAt           int64         `json:"createdAt"`
	HostName            string        `json:"hostName"`
	SnapshotEpoch       SnapshotEpoch `json:"snapshotEpoch"`
	SnapshotStartedAt   int64         `json:"snapshotStartedAt"`
	SnapshotCompletedAt int64         `json:"snapshotCompletedAt"`
	QuiescedUnits       []UnitName    `json:"quiescedUnits"`
	IncludeSensitive    bool          `json:"includeSensitive"`
	Complete            bool          `json:"complete"`
	SignatureAlgorithm  string        `json:"signatureAlgorithm"`
	Signature           Signature     `json:"signature"`
	Entries             []Entry       `json:"entries"`
}

var manifestKeys = []string{
	"schemaVersion", "registryVersion", "registryDigest", "producerVersion", "sourceRevision", "createdAt", "hostName",
	"snapshotEpoch", "snapshotStartedAt", "snapshotCompletedAt", "quiescedUnits", "includeSensitive", "complete",
	"signatureAlgorithm", "signature", "entries",
}

// macPayload is the byte sequence a signature covers: the manifest without
// its signature, keys sorted.
func macPayload(manifest Manifest) ([]byte, error) {
	encoded, err := json.Marshal(manifest)
	if err != nil {
		return nil, err
	}
	return canonicalBundleJSON(encoded, true)
}

func (m *Manager) sign(manifest Manifest) (Signature, error) {
	payload, err := macPayload(manifest)
	if err != nil {
		return Signature{}, err
	}
	signature, err := stateio.Sign(m.cfg.SigningKeyPath, bytes.NewReader(payload))
	if err != nil {
		return Signature{}, &StateError{Msg: err.Error(), Cause: err}
	}
	return NewSignature(signature)
}

func (m *Manager) verifySignature(manifest Manifest) error {
	payload, err := macPayload(manifest)
	if err != nil {
		return err
	}
	if err := stateio.VerifySignature(m.cfg.SigningKeyPath, manifest.Signature.String(), bytes.NewReader(payload)); err != nil {
		return &StateError{Msg: err.Error(), Cause: err}
	}
	return nil
}

func (m *Manager) writeManifest(staging string, manifest *Manifest) error {
	signature, err := m.sign(*manifest)
	if err != nil {
		return err
	}
	manifest.Signature = signature
	encoded, err := nascommon.MarshalIndentJSON(manifest)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(staging, BundleManifest), encoded, 0o600)
}

// maxManifestBytes bounds the manifest member read before it is verified.
const maxManifestBytes = 4 << 20

// decodeManifest decodes untyped manifest bytes into a Manifest. Missing,
// unknown, null or mistyped fields are rejected.
func decodeManifest(raw []byte) (Manifest, error) {
	invalid := func(err error) (Manifest, error) {
		return Manifest{}, causedErrorf(err, "State bundle manifest is invalid: %v", err)
	}
	if err := requireKeys(raw, manifestKeys); err != nil {
		return invalid(err)
	}
	var manifest Manifest
	if err := decodeStrict(raw, &manifest); err != nil {
		return invalid(err)
	}
	var entries []json.RawMessage
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return invalid(err)
	}
	if err := json.Unmarshal(fields["entries"], &entries); err != nil {
		return invalid(err)
	}
	for _, entry := range entries {
		if err := requireKeys(entry, entryKeys, "payload", "digest", "comparisonDigest"); err != nil {
			return invalid(err)
		}
	}
	return manifest, nil
}

// VerifiedBundle is a bundle whose manifest signature and structure were
// checked before anything was extracted from it.
type VerifiedBundle struct {
	path     string
	manifest *Manifest
}

// Staging is an extracted bundle whose payload digests and layout were
// checked against its verified manifest.
type Staging struct {
	dir      string
	manifest *Manifest
}

// openBundle reads the manifest, which must be the first archive member,
// verifies its signature, and checks it against the code-owned registry.
func (m *Manager) openBundle(bundle string) (*VerifiedBundle, error) {
	archive, closeArchive, err := openArchive(bundle, m.cfg)
	if err != nil {
		return nil, err
	}
	defer closeArchive()
	header, err := archive.Next()
	if err != nil {
		return nil, readFailure(err)
	}
	if header.Name != BundleManifest || header.Typeflag != restorerule.TypeReg || header.Size < 0 || header.Size > maxManifestBytes {
		return nil, stateErrorf("State bundle manifest must be the first archive member")
	}
	raw := make([]byte, header.Size)
	if _, err := readFull(archive, raw); err != nil {
		return nil, readFailure(err)
	}
	manifest, err := decodeManifest(raw)
	if err != nil {
		return nil, err
	}
	if err := m.verifySignature(manifest); err != nil {
		return nil, err
	}
	if err := m.checkManifest(&manifest); err != nil {
		return nil, err
	}
	return &VerifiedBundle{path: bundle, manifest: &manifest}, nil
}

// checkManifest applies every rule that needs no payload.
func (m *Manager) checkManifest(manifest *Manifest) error {
	if !restorerule.SupportedFormat(manifest.SchemaVersion, manifest.RegistryVersion, SchemaVersion, RegistryVersion) {
		return stateErrorf("Unsupported state bundle schema or registry version")
	}
	if manifest.CreatedAt < 0 || manifest.SnapshotStartedAt < 0 || manifest.SnapshotCompletedAt < manifest.SnapshotStartedAt {
		return stateErrorf("State bundle snapshot timestamps are invalid")
	}
	if manifest.ProducerVersion == "" || manifest.SourceRevision == "" || manifest.HostName == "" || len(manifest.HostName) > 255 {
		return stateErrorf("State bundle identity fields are invalid")
	}
	seenUnits := map[UnitName]bool{}
	for _, unit := range manifest.QuiescedUnits {
		if seenUnits[unit] {
			return stateErrorf("State bundle quiesced unit list contains duplicates")
		}
		seenUnits[unit] = true
	}
	if manifest.SignatureAlgorithm != "hmac-sha256" {
		return stateErrorf("State bundle signature metadata is invalid")
	}
	if !restorerule.CompatibleVersion(manifest.ProducerVersion, m.cfg.ProducerVersion) {
		return stateErrorf("State bundle producer %s is incompatible with %s", manifest.ProducerVersion, m.cfg.ProducerVersion)
	}
	registry, err := m.cfg.Authorities()
	if err != nil {
		return err
	}
	digest, err := RegistryDigest(registry)
	if err != nil {
		return err
	}
	if manifest.RegistryDigest != digest {
		return stateErrorf("State bundle authority registry does not match this appliance")
	}
	if len(manifest.Entries) != len(registry) {
		return stateErrorf("State bundle does not contain the exact authority set")
	}
	for index, entry := range manifest.Entries {
		if entry.Name != registry[index].Name() {
			return stateErrorf("State bundle authority order does not match the code-owned registry")
		}
		if err := checkEntryContract(entry, registry[index]); err != nil {
			return err
		}
	}
	if manifest.Complete != completeEntries(manifest.Entries) {
		return stateErrorf("State bundle completeness does not match its authority entries")
	}
	if !manifest.IncludeSensitive {
		for _, entry := range manifest.Entries {
			if entry.Sensitive && entry.Status == StatusCaptured {
				return stateErrorf("State bundle captures sensitive state while includeSensitive is false")
			}
		}
	}
	return nil
}

func checkEntryContract(entry Entry, authority Authority) error {
	name := entry.Name.String()
	if entry.Source != authority.Source() || entry.Kind != authority.Kind() || entry.Sensitive != authority.Sensitive() {
		return stateErrorf("State authority contract changed for %s", name)
	}
	switch entry.Status {
	case StatusCaptured:
		if entry.Payload == nil || entry.Digest == nil {
			return stateErrorf("Captured authority is incomplete: %s", name)
		}
		if entry.Payload.String() != PayloadRoot+"/"+name {
			return stateErrorf("State authority payload path is not canonical: %s", name)
		}
		if authority.Kind() == KindDatabase && entry.ComparisonDigest == nil {
			return stateErrorf("Database authority lacks a comparison digest: %s", name)
		}
		if authority.Kind() == KindPath && entry.ComparisonDigest != nil {
			return stateErrorf("Path authority unexpectedly contains a comparison digest: %s", name)
		}
	case StatusOmittedSensitive, StatusAbsent, StatusMissingRequired:
		if entry.Payload != nil || entry.Digest != nil || entry.ComparisonDigest != nil {
			return stateErrorf("Uncaptured authority contains payload metadata: %s", name)
		}
	case StatusSkipped:
		return stateErrorf("Restore-only status in bundle authority: %s", name)
	default:
		return stateErrorf("Unknown status in bundle authority: %s", name)
	}
	if entry.Status == StatusAbsent && !authority.Optional() {
		return stateErrorf("Required authority cannot be represented as absent: %s", name)
	}
	if entry.Status == StatusOmittedSensitive && !authority.Sensitive() {
		return stateErrorf("Non-sensitive authority cannot be omitted as sensitive: %s", name)
	}
	return nil
}

// extractVerified unpacks a verified bundle and checks its payloads against
// the manifest that was verified first.
func (m *Manager) extractVerified(bundle *VerifiedBundle, destination string) (*Staging, error) {
	if err := m.extractUnverified(bundle.path, destination); err != nil {
		return nil, err
	}
	manifest := bundle.manifest
	var expected, actual []string
	var present []bool
	var names []AuthorityName
	for _, entry := range manifest.Entries {
		if entry.Status != StatusCaptured {
			continue
		}
		payload := filepath.Join(destination, filepath.FromSlash(entry.Payload.String()))
		exists, err := pathExists(payload)
		if err != nil {
			return nil, err
		}
		digest := ""
		if exists {
			if digest, err = stateio.DigestPath(payload); err != nil {
				return nil, causedErrorf(err, "%s", err.Error())
			}
		}
		names, present = append(names, entry.Name), append(present, exists)
		expected, actual = append(expected, entry.Digest.String()), append(actual, digest)
	}
	if failed := restorerule.FirstFailure(present, expected, actual); failed >= 0 {
		return nil, stateErrorf("State authority checksum failed: %s", names[failed])
	}
	if err := checkStagingLayout(destination, manifest.Entries); err != nil {
		return nil, err
	}
	return &Staging{dir: destination, manifest: manifest}, nil
}

// stageBundle verifies, then extracts, a bundle.
func (m *Manager) stageBundle(bundle, destination string) (*Staging, error) {
	verified, err := m.openBundle(bundle)
	if err != nil {
		return nil, err
	}
	return m.extractVerified(verified, destination)
}

func checkStagingLayout(staging string, entries []Entry) error {
	top, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	topNames := make([]string, len(top))
	for index, item := range top {
		topNames[index] = item.Name()
	}
	if !restorerule.TopLevel(topNames) {
		return stateErrorf("State bundle contains unmanifested top-level objects")
	}
	root := filepath.Join(staging, PayloadRoot)
	mode, exists, err := lstatMode(root)
	if err != nil {
		return err
	}
	if !exists || mode&fs.ModeDir == 0 || mode&fs.ModeSymlink != 0 {
		return stateErrorf("State bundle payload root is missing or invalid")
	}
	var expected []string
	for _, entry := range entries {
		if entry.Status == StatusCaptured {
			expected = append(expected, entry.Name.String())
		}
	}
	actual, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	actualNames := make([]string, len(actual))
	for index, item := range actual {
		actualNames[index] = item.Name()
	}
	if !restorerule.SameSet(expected, actualNames) {
		return stateErrorf("State bundle payload set does not match the manifest")
	}
	return nil
}

func completeEntries(entries []Entry) bool {
	for _, entry := range entries {
		if entry.Status == StatusOmittedSensitive || entry.Status == StatusMissingRequired {
			return false
		}
	}
	return true
}
