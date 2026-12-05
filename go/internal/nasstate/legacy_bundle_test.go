package nasstate

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestLegacyRegistryDigestKeepsOriginalWireEncoding(t *testing.T) {
	fixture := newFixture(t, registryJSON(t, pathSpec("test", "/srv/état&😀", false, true, "0700")))
	registry, err := fixture.cfg.Authorities()
	mustNotFail(t, err)
	got, err := RegistryDigest(registry)
	mustNotFail(t, err)
	const want = "5874759d1a0082ee4c92d5454c6553f3e130f382f8a78e62c20a6869fcd811cc"
	if got.String() != want {
		t.Fatalf("legacy registry digest = %s, want %s", got, want)
	}
}

func TestValidateArchiveFromPreviousExporter(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	registry, err := f.m.cfg.Authorities()
	mustNotFail(t, err)
	digest, err := RegistryDigest(registry)
	mustNotFail(t, err)
	path := f.repack(bundle, func(staging string) {
		manifestPath := f.manifestPath(staging)
		var manifest map[string]any
		mustNotFail(t, json.Unmarshal([]byte(f.read(manifestPath)), &manifest))
		delete(manifest, "signature")
		manifest["registryDigest"] = digest.String()
		manifest["hostName"] = json.RawMessage(`"n\u00e4s&storage"`)
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		encoder.SetEscapeHTML(false)
		mustNotFail(t, encoder.Encode(manifest))
		key, err := hex.DecodeString(strings.Repeat("ab", 32))
		mustNotFail(t, err)
		mac := hmac.New(sha256.New, key)
		mac.Write(bytes.TrimSuffix(encoded.Bytes(), []byte("\n")))
		manifest["signature"] = hex.EncodeToString(mac.Sum(nil))
		encoded.Reset()
		encoder.SetIndent("", "  ")
		mustNotFail(t, encoder.Encode(manifest))
		mustNotFail(t, os.WriteFile(manifestPath, encoded.Bytes(), 0o600))
	})
	manifest, err := f.m.validateBundle(path)
	mustNotFail(t, err)
	if manifest.HostName != "näs&storage" {
		t.Fatalf("restored manifest host = %q", manifest.HostName)
	}
	tampered := f.repack(path, func(staging string) {
		f.rewriteRaw(staging, func(manifest map[string]any) { manifest["hostName"] = "different" })
	})
	_, err = f.m.validateBundle(tampered)
	mustFail(t, err, "signature verification failed")
}
