package nasstate

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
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

var signingKeyPattern = regexp.MustCompile(`^[0-9A-Fa-f]{64,256}$`)

func (m *Manager) signingKey() ([]byte, error) {
	path := m.cfg.SigningKeyPath
	// #nosec G304 -- reads the backup signing key at its configured filesystem location.
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, causedErrorf(err, "State bundle signing key is unavailable: %s", path)
	}
	text := string(bytes.TrimSpace(raw))
	if !signingKeyPattern.MatchString(text) {
		return nil, stateErrorf("State bundle signing key at %s has an invalid format: must be 64-256 hex digits", path)
	}
	if len(bytes.Trim([]byte(text), "0")) == 0 {
		return nil, stateErrorf("State bundle signing key at %s must not be all zeros", path)
	}
	key, err := hex.DecodeString(text)
	if err != nil {
		return nil, stateErrorf("State bundle signing key at %s has an invalid format: must be 64-256 hex digits", path)
	}
	return key, nil
}

func (m *Manager) sign(manifest Manifest) (Signature, error) {
	key, err := m.signingKey()
	if err != nil {
		return Signature{}, err
	}
	payload, err := macPayload(manifest)
	if err != nil {
		return Signature{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return NewSignature(hex.EncodeToString(mac.Sum(nil)))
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

var versionPrefixPattern = regexp.MustCompile(`^(\d+)\.(\d+)\.`)

func compatibleVersion(producer, current string) bool {
	if current == "unknown" {
		return true
	}
	left, right := versionPrefixPattern.FindStringSubmatch(producer), versionPrefixPattern.FindStringSubmatch(current)
	return left != nil && right != nil && left[1] == right[1] && left[2] == right[2]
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
	if header.Name != BundleManifest || header.Typeflag != tarTypeReg || header.Size < 0 || header.Size > maxManifestBytes {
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
	if manifest.SchemaVersion != SchemaVersion || manifest.RegistryVersion != RegistryVersion {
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
	if !compatibleVersion(manifest.ProducerVersion, m.cfg.ProducerVersion) {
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
	for _, entry := range manifest.Entries {
		if entry.Status != StatusCaptured {
			continue
		}
		payload := filepath.Join(destination, filepath.FromSlash(entry.Payload.String()))
		exists, err := pathExists(payload)
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, stateErrorf("State authority checksum failed: %s", entry.Name)
		}
		actual, err := stateio.DigestPath(payload)
		if err != nil {
			return nil, causedErrorf(err, "%s", err.Error())
		}
		if actual != entry.Digest.String() {
			return nil, stateErrorf("State authority checksum failed: %s", entry.Name)
		}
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
	if len(top) != 2 {
		return stateErrorf("State bundle contains unmanifested top-level objects")
	}
	for _, item := range top {
		if item.Name() != BundleManifest && item.Name() != PayloadRoot {
			return stateErrorf("State bundle contains unmanifested top-level objects")
		}
	}
	root := filepath.Join(staging, PayloadRoot)
	mode, exists, err := lstatMode(root)
	if err != nil {
		return err
	}
	if !exists || mode&fs.ModeDir == 0 || mode&fs.ModeSymlink != 0 {
		return stateErrorf("State bundle payload root is missing or invalid")
	}
	expected := map[string]bool{}
	for _, entry := range entries {
		if entry.Status == StatusCaptured {
			expected[entry.Name.String()] = true
		}
	}
	actual, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	if len(actual) != len(expected) {
		return stateErrorf("State bundle payload set does not match the manifest")
	}
	for _, item := range actual {
		if !expected[item.Name()] {
			return stateErrorf("State bundle payload set does not match the manifest")
		}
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
