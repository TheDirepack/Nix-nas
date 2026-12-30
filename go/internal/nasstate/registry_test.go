package nasstate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/restorerule"
)

func validSpec() map[string]any {
	return map[string]any{
		"name": "ok", "source": "/x", "kind": "path", "sensitive": false, "optional": false,
		"restoreStrategy": "path-policy", "owner": "root", "group": "root", "rootMode": "0750",
	}
}

func with(changes map[string]any) map[string]any {
	spec := validSpec()
	for key, value := range changes {
		spec[key] = value
	}
	return spec
}

func registryOf(items ...any) string {
	encoded, _ := json.Marshal(items)
	return string(encoded)
}

func TestGeneratedRegistryIsRequired(t *testing.T) {
	cfg := DefaultConfig()
	_, err := cfg.Authorities()
	mustFail(t, err, "registry is required")
	cfg.RegistryFile = ""
	_, err = cfg.Authorities()
	mustFail(t, err, "required")
}

func TestRegistryValidationFailsClosed(t *testing.T) {
	cases := []struct {
		name, raw, fragment string
	}{
		{"not json", "not-json", "Invalid state registry"},
		{"object", "{}", "Invalid state registry"},
		{"non-object item", "[1]", "Invalid state authority"},
		{"missing fields", `[{"name":"bad"}]`, "Invalid state authority"},
		{"extra field", registryOf(with(map[string]any{"extra": 1})), "Invalid state authority"},
		{"uppercase name", registryOf(with(map[string]any{"name": "BAD"})), "name is invalid"},
		{"long name", registryOf(with(map[string]any{"name": "a" + strings.Repeat("b", 64)})), "name is invalid"},
		{"null name", registryOf(with(map[string]any{"name": nil})), "Invalid state authority"},
		{"empty source", registryOf(with(map[string]any{"source": ""})), "invalid source"},
		{"relative source", registryOf(with(map[string]any{"source": "etc/x"})), "clean absolute source"},
		{"unclean source", registryOf(with(map[string]any{"source": "/etc/../x"})), "clean absolute source"},
		{"bad kind", registryOf(with(map[string]any{"kind": "other"})), "invalid authority kind"},
		{"string boolean", registryOf(with(map[string]any{"sensitive": "no"})), "Invalid state authority"},
		{"integer boolean", registryOf(with(map[string]any{"optional": 1})), "Invalid state authority"},
		{"missing owner", registryOf(with(map[string]any{"owner": nil})), "requires an owner"},
		{"owner with colon", registryOf(with(map[string]any{"owner": "a:b"})), "requires an owner"},
		{"missing group", registryOf(with(map[string]any{"group": ""})), "requires a group"},
		{"mode without zero", registryOf(with(map[string]any{"rootMode": "755"})), "Invalid state authority"},
		{"mode not octal", registryOf(with(map[string]any{"rootMode": "0958"})), "Invalid state authority"},
		{"mode with setuid", registryOf(with(map[string]any{"rootMode": "4755"})), "Invalid state authority"},
		{"bad strategy", registryOf(with(map[string]any{"restoreStrategy": "raw-copy"})), "invalid restore strategy"},
		{"database", registryOf(with(map[string]any{"kind": "database"})), "invalid authority kind"},
		{"duplicates", registryOf(with(map[string]any{"name": "same"}), with(map[string]any{"name": "same"})), "must be unique"},
		{"trailing data", registryOf(with(nil)) + " []", "Invalid state registry"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			cfg := DefaultConfig()
			raw := test.raw
			cfg.RegistryJSON = &raw
			_, err := cfg.Authorities()
			if !isStateError(err) {
				t.Fatalf("error = %v", err)
			}
			mustFail(t, err, test.fragment)
		})
	}
	cfg := DefaultConfig()
	raw := registryOf(with(nil))
	cfg.RegistryJSON = &raw
	registry, err := cfg.Authorities()
	mustNotFail(t, err)
	if len(registry) != 1 || registry[0].spec.Owner == nil || *registry[0].spec.Owner != "root" || registry[0].Name().String() != "ok" {
		t.Fatalf("registry = %+v", registry)
	}
}

func TestRegistryFileTakesPrecedenceAndFailsClosed(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "registry.json")
	mustNotFail(t, os.WriteFile(file, []byte("broken"), 0o600))
	cfg := DefaultConfig()
	cfg.RegistryFile = file
	_, err := cfg.Authorities()
	mustFail(t, err, "Invalid state registry")
	cfg.RegistryFile = filepath.Join(dir, "missing.json")
	_, err = cfg.Authorities()
	mustFail(t, err, "Invalid state registry file")
	mustNotFail(t, os.WriteFile(file, []byte(registryOf(validSpec())), 0o600))
	other := "not-json"
	cfg.RegistryFile, cfg.RegistryJSON = file, &other
	registry, err := cfg.Authorities()
	mustNotFail(t, err)
	if len(registry) != 1 || registry[0].Name().String() != "ok" {
		t.Fatalf("registry = %+v", registry)
	}
}

func TestRegistryDigestIsStableAndOrderSensitive(t *testing.T) {
	one := authorityFor(t, pathSpec("one", "/one", false, false, "0750"))
	two := authorityFor(t, pathSpec("two", "/tmp/tö", true, false, "0700"))
	first, err := RegistryDigest([]Authority{one, two})
	mustNotFail(t, err)
	again, _ := RegistryDigest([]Authority{one, two})
	swapped, _ := RegistryDigest([]Authority{two, one})
	if first != again || first == swapped {
		t.Fatalf("digests: %s %s %s", first, again, swapped)
	}
	encoded, err := json.Marshal([]Authority{two})
	mustNotFail(t, err)
	const expected = `[{"name":"two","source":"/tmp/tö","kind":"path","sensitive":true,"optional":false,"restoreStrategy":"path-policy","owner":"root","group":"root","rootMode":"0700"}]`
	if string(encoded) != expected {
		t.Fatalf("encoded = %s", encoded)
	}
}

func TestTypedValuesRejectMalformedText(t *testing.T) {
	for text, constructor := range map[string]func(string) error{
		strings.Repeat("A", 64): func(s string) error { _, err := NewDigest(s); return err },
		strings.Repeat("a", 63): func(s string) error { _, err := NewDigest(s); return err },
		"zz":                    func(s string) error { _, err := NewSnapshotEpoch(s); return err },
		strings.Repeat("a", 23): func(s string) error { _, err := NewRestoreID(s); return err },
		"Upper":                 func(s string) error { _, err := NewAuthorityName(s); return err },
		"1abc":                  func(s string) error { _, err := NewAuthorityName(s); return err },
		"":                      func(s string) error { _, err := NewUnitName(s); return err },
		"a b.service":           func(s string) error { _, err := NewUnitName(s); return err },
		"--now":                 func(s string) error { _, err := NewUnitName(s); return err },
		"0958":                  func(s string) error { _, err := NewRootMode(s); return err },
		"750":                   func(s string) error { _, err := NewRootMode(s); return err },
	} {
		if constructor(text) == nil {
			t.Errorf("%q was accepted", text)
		}
	}
	if mode, err := NewRootMode("0750"); err != nil || mode != 0o750 {
		t.Fatalf("mode = %o, %v", mode, err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	env := map[string]string{
		"NAS_STATE_ROLLBACK_ROOT": "/r", "NAS_STATE_RUNTIME_ROOT": "/t", "NAS_STATE_RESTORE_JOURNAL": "/j",
		"NAS_VERSION": "2.3.4", "NAS_SOURCE_REVISION": "abc", "NAS_STATE_SIGNING_KEY": "/k", "NAS_STATE_REGISTRY_FILE": "/reg",
		"NAS_STATE_ALLOW_UNPRIVILEGED": "1", "NAS_STATE_EXPORT_QUIESCE": "0", "NAS_STATE_QUIESCE_UNITS_JSON": "[]",
		"NAS_STATE_RESTORE_UNITS_JSON": `["a"]`, "NAS_V2_EFFECTIVE": "/e",
		"NAS_STATE_MAX_ARCHIVE_MEMBERS": "7", "NAS_STATE_MAX_ARCHIVE_BYTES": "99", "NAS_STATE_MAX_ARCHIVE_METADATA_BYTES": "5",
		"NAS_STATE_ROLLBACK_RETAIN_COUNT": "1", "NAS_STATE_ROLLBACK_RETAIN_SECONDS": "0", "NAS_STATE_COMMAND_OUTPUT_BYTES": "4096",
	}
	lookup := func(key string) (string, bool) { value, ok := env[key]; return value, ok }
	cfg, err := ConfigFromEnv(lookup)
	mustNotFail(t, err)
	if cfg.RollbackRoot != "/r" || cfg.RuntimeRoot != "/t" || cfg.RestoreJournal != "/j" || cfg.ProducerVersion != "2.3.4" ||
		cfg.SourceRevision != "abc" || cfg.SigningKeyPath != "/k" || cfg.RegistryFile != "/reg" || !cfg.AllowUnprivileged || cfg.ExportQuiesce ||
		cfg.QuiesceUnitsJSON == nil || cfg.RestoreUnitsJSON != `["a"]` || cfg.EffectivePath != "/e" ||
		cfg.MaxArchiveMembers != 7 || cfg.MaxArchiveBytes != 99 || cfg.MaxMetadataBytes != 5 ||
		cfg.RollbackRetainCount != 1 || cfg.RollbackRetainSeconds != 0 || cfg.CommandOutputLimit != 4096 {
		t.Fatalf("cfg = %+v", cfg)
	}
	defaults, err := ConfigFromEnv(func(string) (string, bool) { return "", false })
	mustNotFail(t, err)
	if defaults.RollbackRoot != "/var/lib/nas-state" || !defaults.ExportQuiesce || defaults.MaxArchiveBytes != 20<<30 || defaults.ProducerVersion != "unknown" {
		t.Fatalf("defaults = %+v", defaults)
	}
	env["NAS_V2_EFFECTIVE"] = ""
	if empty, err := ConfigFromEnv(lookup); err != nil || empty.EffectivePath != nascommon.DefaultEffectivePath || defaults.EffectivePath != empty.EffectivePath {
		t.Fatalf("effective path = %q, %v", empty.EffectivePath, err)
	}
	env["NAS_STATE_MAX_ARCHIVE_BYTES"] = "lots"
	_, err = ConfigFromEnv(lookup)
	mustFail(t, err, "NAS_STATE_MAX_ARCHIVE_BYTES")
	env["NAS_STATE_MAX_ARCHIVE_BYTES"] = "99"
	// Out-of-range limits are refused rather than clamped.
	for key, value := range map[string]string{
		"NAS_STATE_MAX_ARCHIVE_MEMBERS": "0", "NAS_STATE_MAX_ARCHIVE_BYTES": "17592186044417",
		"NAS_STATE_MAX_ARCHIVE_METADATA_BYTES": "-1", "NAS_STATE_ROLLBACK_RETAIN_COUNT": "0",
		"NAS_STATE_ROLLBACK_RETAIN_SECONDS": "9223372036854775807", "NAS_STATE_COMMAND_OUTPUT_BYTES": "1",
	} {
		previous := env[key]
		env[key] = value
		_, err = ConfigFromEnv(lookup)
		mustFail(t, err, key)
		env[key] = previous
	}
}

func TestMissingSigningKeyCannotEnableUnsignedBundles(t *testing.T) {
	f := newFixture(t, "")
	f.m.cfg.SigningKeyPath = f.path("missing-key")
	_, err := f.m.sign(Manifest{})
	mustFail(t, err, "authentication key is unavailable")
}

func TestASigningKeyThatOthersCanReadIsRefused(t *testing.T) {
	f := newFixture(t, "")
	f.write("shared-key", strings.Repeat("ab", 32)+"\n", 0o600)
	mustNotFail(t, os.Chmod(f.path("shared-key"), 0o644))
	f.m.cfg.SigningKeyPath = f.path("shared-key")
	_, err := f.m.sign(Manifest{})
	mustFail(t, err, "authentication key is unavailable")
	mustNotFail(t, os.Symlink(f.path("signing-key"), f.path("linked-key")))
	f.m.cfg.SigningKeyPath = f.path("linked-key")
	_, err = f.m.sign(Manifest{})
	mustFail(t, err, "authentication key is unavailable")
}

func TestSigningKeyFormatIsEnforced(t *testing.T) {
	f := newFixture(t, "")
	for name, content := range map[string]string{
		"short": strings.Repeat("ab", 31), "non-hex": strings.Repeat("zz", 32), "zero": strings.Repeat("00", 32),
		"long": strings.Repeat("ab", 129), "empty": "",
		"trailing": strings.Repeat("ab", 32) + strings.Repeat(" ", 2048) + "cd",
	} {
		t.Run(name, func(t *testing.T) {
			f.write("bad-key", content+"\n", 0o600)
			f.m.cfg.SigningKeyPath = f.path("bad-key")
			_, err := f.m.sign(Manifest{})
			if !isStateError(err) {
				t.Fatalf("error = %v", err)
			}
		})
	}
	f.write("good-key", strings.Repeat("Ab", 32)+"\n", 0o600)
	f.m.cfg.SigningKeyPath = f.path("good-key")
	one, err := f.m.sign(Manifest{HostName: "h", Signature: Signature{}})
	mustNotFail(t, err)
	two, _ := f.m.sign(Manifest{HostName: "h"})
	other, _ := f.m.sign(Manifest{HostName: "other"})
	if one != two || one == other {
		t.Fatalf("signatures: %s %s %s", one, two, other)
	}
}

func TestCompatibleVersionRequiresSameMajorMinor(t *testing.T) {
	for _, test := range []struct {
		producer, current string
		want              bool
	}{
		{"2.1.0-alpha.1", "2.1.5", true}, {"2.1.0", "2.2.0", false}, {"3.1.0", "2.1.0", false}, {"anything", "unknown", true},
		{"garbage", "2.1.0", false}, {"2.1.0", "garbage", false},
	} {
		if got := restorerule.CompatibleVersion(test.producer, test.current); got != test.want {
			t.Errorf("restorerule.CompatibleVersion(%q, %q) = %v", test.producer, test.current, got)
		}
	}
}
