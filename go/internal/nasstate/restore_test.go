package nasstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// standard sets up the public/sensitive/optional registry over files below
// the fixture root.
func (f *fixture) standard(publicContent, sensitiveContent string) (public, sensitive, optional string) {
	f.t.Helper()
	public = f.write("public.txt", publicContent, 0o640)
	sensitive = f.write("sensitive.txt", sensitiveContent, 0o600)
	optional = f.path("missing")
	registry := standardRegistry(f.t, public, sensitive, optional)
	f.cfg.RegistryJSON = &registry
	f.m.cfg.RegistryJSON = &registry
	return public, sensitive, optional
}

func rowStatus(result CompareResult, name string) string {
	for _, row := range result.Report.Authorities {
		if row.Name.String() == name {
			return row.Status
		}
	}
	return ""
}

func TestExportValidateAndDiffPreservePrivateStateContract(t *testing.T) {
	f := newFixture(t, "")
	public := f.path("public")
	mustNotFail(t, os.Mkdir(public, 0o750))
	mustNotFail(t, os.WriteFile(filepath.Join(public, "settings.json"), []byte("{\"mode\":\"always\"}\n"), 0o644))
	sensitive := f.write("secret.txt", "secret\n", 0o600)
	missing := f.path("missing")
	registry := standardRegistry(t, public, sensitive, missing)
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("state.tar.gz")

	manifest := f.export(bundle, false)
	if manifest.Complete {
		t.Fatal("a bundle that omits sensitive state must not be complete")
	}
	if info, err := os.Stat(bundle); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode: %v %v", info, err)
	}
	validated, err := f.m.validateBundle(bundle)
	mustNotFail(t, err)
	if validated.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %d", validated.SchemaVersion)
	}
	result, err := f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if result.Drift || result.Report.Result != "indeterminate" || rowStatus(result, "sensitive") != "omitted-sensitive" {
		t.Fatalf("diff = %v", result.Report)
	}
	mustNotFail(t, os.WriteFile(missing, []byte("unexpected"), 0o644))
	result, err = f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if !result.Drift || rowStatus(result, "optional") != "drift" {
		t.Fatalf("diff = %v", result.Report)
	}
	mustNotFail(t, os.Remove(missing))
	mustNotFail(t, os.WriteFile(filepath.Join(public, "settings.json"), []byte("{\"mode\":\"off\"}\n"), 0o644))
	result, err = f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if !result.Drift || rowStatus(result, "public") != "drift" {
		t.Fatalf("diff = %v", result.Report)
	}
}

// An older state must not shorten the audit log.
func TestARestoreAddsToTheAuditLog(t *testing.T) {
	f := newFixture(t, "")
	log, other := f.path("audit"), f.path("other.txt")
	month := filepath.Join(log, "2026-12.jsonl")
	mustNotFail(t, os.MkdirAll(log, 0o700))
	mustNotFail(t, os.WriteFile(month, []byte("one\ntwo\n"), 0o600))
	mustNotFail(t, os.WriteFile(other, []byte("old"), 0o640))
	spec := pathSpec("audit-log", log, false, false, "0700")
	spec.Strategy = "append-only"
	registry := registryJSON(t, spec, pathSpec("other", other, false, false, "0640"))
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("state.tar.gz")
	f.export(bundle, false)

	mustNotFail(t, os.WriteFile(month, []byte("two\nthree\n"), 0o600))
	mustNotFail(t, os.WriteFile(other, []byte("new"), 0o640))
	host, err := f.m.hostname()
	mustNotFail(t, err)
	_, err = f.m.restoreBundle(bundle, RestoreOptions{ConfirmHost: host})
	mustNotFail(t, err)
	if text, _ := os.ReadFile(month); string(text) != "two\nthree\none\n" {
		t.Fatalf("log = %q", text)
	}
	if text, _ := os.ReadFile(other); string(text) != "old" {
		t.Fatalf("other = %q", text)
	}
	// The log only grows, so a longer one is no difference.
	mustNotFail(t, os.WriteFile(month, []byte("one\ntwo\nthree\nfour\n"), 0o600))
	result, err := f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if result.Drift {
		t.Fatalf("diff = %v", result.Report)
	}
}

func TestHashPathDetectsAnyByteChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "authority.conf")
	original := []byte("key=value\nother=one\n")
	mustNotFail(t, os.WriteFile(path, original, 0o600))
	baseline, err := hashPath(path)
	mustNotFail(t, err)
	if again, _ := hashPath(path); again != baseline {
		t.Fatal("digest is not stable")
	}
	for _, changed := range []string{"key=value\r\nother=one\n", "key=value\nother=one   \n", "key=value\nother=one\n\x00", "key=value2\nother=one\n"} {
		mustNotFail(t, os.WriteFile(path, []byte(changed), 0o600))
		if digest, _ := hashPath(path); digest == baseline {
			t.Errorf("%q did not change the digest", changed)
		}
	}
	mustNotFail(t, os.WriteFile(path, original, 0o600))
	if digest, _ := hashPath(path); digest != baseline {
		t.Fatal("digest did not return to baseline")
	}
}

func TestHashPathCoversModesAndStructure(t *testing.T) {
	root := t.TempDir()
	tree := filepath.Join(root, "tree")
	mustNotFail(t, os.MkdirAll(filepath.Join(tree, "sub"), 0o755))
	mustNotFail(t, os.WriteFile(filepath.Join(tree, "sub", "a"), []byte("a"), 0o640))
	baseline, err := hashPath(tree)
	mustNotFail(t, err)
	mustNotFail(t, os.Chmod(filepath.Join(tree, "sub", "a"), 0o600))
	if changed, _ := hashPath(tree); changed == baseline {
		t.Fatal("mode change did not change the digest")
	}
	mustNotFail(t, os.Symlink("sub", filepath.Join(tree, "link")))
	if _, err := hashPath(tree); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink in tree: %v", err)
	}
}

func TestEnsureSafeTreeRejectsLinksAndSpecialFiles(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	mustNotFail(t, os.WriteFile(target, []byte("x"), 0o600))
	link := filepath.Join(root, "link")
	mustNotFail(t, os.Symlink(target, link))
	mustFail(t, EnsureSafeTree(link), "may not be a symlink")
	tree := filepath.Join(root, "tree")
	mustNotFail(t, os.Mkdir(tree, 0o755))
	mustNotFail(t, os.Symlink(target, filepath.Join(tree, "inner")))
	mustFail(t, EnsureSafeTree(tree), "contains a symlink")
	mustNotFail(t, os.Remove(filepath.Join(tree, "inner")))
	mustNotFail(t, EnsureSafeTree(tree))
	mustNotFail(t, EnsureSafeTree(filepath.Join(root, "absent")))
	mustNotFail(t, EnsureSafeTree(target))
}

func TestDriftAndRestoreDetectExactContentChanges(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("mode=one\n", "secret=one\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mode=two\n"), 0o640))
	result, err := f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if !result.Drift || rowStatus(result, "public") != "drift" {
		t.Fatalf("diff = %v", result.Report)
	}
	_, err = f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	if got := f.read(public); got != "mode=one\n" {
		t.Fatalf("public = %q", got)
	}
}

func TestCompareMatchesFileAuthorityWhoseNameDiffersFromItsSource(t *testing.T) {
	f := newFixture(t, "")
	f.standard("mode=one\n", "secret=one\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	result, err := f.m.compareBundle(bundle)
	mustNotFail(t, err)
	if result.Drift || rowStatus(result, "public") != "match" {
		t.Fatalf("diff = %v", result.Report)
	}
}

func TestRestoreSkipsUnchangedAuthorityWhoseModeDiffers(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("mode=one\n", "secret=one\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.Chmod(public, 0o600))
	result, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	if !result.Skipped || result.Reason != "no drift" {
		t.Fatalf("result = %v", result)
	}
	if info, _ := os.Stat(public); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	if f.journal()["status"] != "skipped-unchanged" {
		t.Fatalf("journal = %v", f.journal())
	}
}

func TestRestorePrecheckToleratesFailuresAndStillRestores(t *testing.T) {
	f := newFixture(t, "")
	public, sensitive, _ := f.standard("bundle-public\n", "bundle-sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	mustNotFail(t, os.WriteFile(sensitive, []byte("mutated-sensitive\n"), 0o600))
	calls := 0
	real := f.m.fn.contentMatches
	f.m.fn.contentMatches = func(live, payload string) (bool, error) {
		calls++
		if calls == 1 {
			return false, errors.New("read failed during the drift pre-check")
		}
		return real(live, payload)
	}
	result, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	if calls != 1 || result.Skipped {
		t.Fatalf("calls=%d result=%v", calls, result)
	}
	if f.read(public) != "bundle-public\n" || f.read(sensitive) != "bundle-sensitive\n" {
		t.Fatal("restore did not apply the bundle")
	}
}

func TestCompleteBundleRestoresFilesAndCreatesRollbackBundle(t *testing.T) {
	f := newFixture(t, "")
	public, sensitive, _ := f.standard("original-public\n", "original-sensitive\n")
	manifest := f.export(f.path("state.tar.gz"), true)
	if !manifest.Complete {
		t.Fatal("bundle is not complete")
	}
	mustNotFail(t, os.WriteFile(public, []byte("mutated-public\n"), 0o640))
	mustNotFail(t, os.WriteFile(sensitive, []byte("mutated-sensitive\n"), 0o600))
	result, err := f.restore(f.path("state.tar.gz"), RestoreOptions{IncludeSensitive: true})
	mustNotFail(t, err)
	if f.read(public) != "original-public\n" || f.read(sensitive) != "original-sensitive\n" {
		t.Fatal("files were not restored")
	}
	if info, _ := os.Stat(public); info.Mode().Perm() != 0o640 {
		t.Fatalf("public mode = %o", info.Mode().Perm())
	}
	rollback := result.RollbackBundle
	validated, err := f.m.validateBundle(rollback)
	mustNotFail(t, err)
	if !validated.Complete {
		t.Fatal("rollback bundle is not complete")
	}
	if f.journal()["status"] != "committed" {
		t.Fatalf("journal = %v", f.journal())
	}
}

func TestRestoreRollsBackWhenPostRestoreActivationFails(t *testing.T) {
	f := newFixture(t, "")
	public, sensitive, _ := f.standard("bundle\n", "bundle-secret\n")
	f.export(f.path("state.tar.gz"), true)
	mustNotFail(t, os.WriteFile(public, []byte("pre-restore\n"), 0o640))
	mustNotFail(t, os.WriteFile(sensitive, []byte("pre-restore-secret\n"), 0o600))
	f.onCommand = func(argv []string) (nascommon.CommandResult, bool, error) {
		if reflect.DeepEqual(argv, []string{"systemctl", "daemon-reload"}) {
			return nascommon.CommandResult{}, true, errors.New("activation failed")
		}
		return nascommon.CommandResult{}, false, nil
	}
	_, err := f.restore(f.path("state.tar.gz"), RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "activation failed")
	if f.read(public) != "pre-restore\n" || f.read(sensitive) != "pre-restore-secret\n" {
		t.Fatal("rollback did not restore the pre-restore state")
	}
}

func TestFailedQuiesceNeverAppliesDataRollback(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("original", "secret")
	f.export(f.path("state.tar.gz"), true)
	mustNotFail(t, os.WriteFile(public, []byte("current"), 0o640))
	recovered, applied := 0, 0
	f.m.fn.stopUnits = func(UnitSnapshot) error { return stateErrorf("stop failed") }
	f.m.fn.restoreUnits = func(UnitSnapshot) error { recovered++; return nil }
	realApply := f.m.applyExtracted
	f.m.fn.applyExtracted = func(staging *Staging, manifest *Manifest, absence bool) error {
		applied++
		return realApply(staging, manifest, absence)
	}
	_, err := f.restore(f.path("state.tar.gz"), RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "stop failed")
	if recovered != 1 || applied != 0 || f.read(public) != "current" {
		t.Fatalf("recovered=%d applied=%d public=%q", recovered, applied, f.read(public))
	}
	if f.journal()["status"] != "failed-before-apply" {
		t.Fatalf("journal = %v", f.journal())
	}
}

func TestRestoreRequiresMatchingHostAndSensitiveOptIn(t *testing.T) {
	f := newFixture(t, "")
	f.standard("public", "sensitive")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	_, err := f.restore(bundle, RestoreOptions{ConfirmHost: "not-this-host", IncludeSensitive: true})
	mustFail(t, err, "hostname")
	if f.journal()["status"] != "failed" {
		t.Fatalf("journal = %v", f.journal())
	}
	_, err = f.restore(bundle, RestoreOptions{})
	mustFail(t, err, "include-sensitive")
	partialBundle := f.path("partial.tar.gz")
	f.export(partialBundle, false)
	_, err = f.restore(partialBundle, RestoreOptions{})
	mustFail(t, err, "allow-partial")
}

func TestRestoreRequiresRoot(t *testing.T) {
	f := newFixture(t, "")
	f.m.cfg.AllowUnprivileged = false
	f.m.euid = func() int { return 1000 }
	_, err := f.m.restoreBundle("x", RestoreOptions{})
	mustFail(t, err, "require root")
	_, err = f.m.exportBundle(f.path("x"), false, nil)
	mustFail(t, err, "require root")
	_, err = f.m.acknowledgeRestoreRecovery("a", "h")
	mustFail(t, err, "require root")
}

func TestRestoreAbsenceRequiresExplicitPolicy(t *testing.T) {
	f := newFixture(t, "")
	public, sensitive, optional := f.standard("public", "sensitive")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(optional, []byte("appeared"), 0o644))
	mustNotFail(t, os.WriteFile(public, []byte("live-public"), 0o640))
	mustNotFail(t, os.WriteFile(sensitive, []byte("live-sensitive"), 0o600))
	applied, stopped := 0, 0
	f.m.fn.applyExtracted = func(*Staging, *Manifest, bool) error { applied++; return nil }
	f.m.fn.stopUnits = func(UnitSnapshot) error { stopped++; return nil }
	_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "restore-absence")
	if applied != 0 || stopped != 0 {
		t.Fatalf("applied=%d stopped=%d: conflict must be rejected while the runtime is untouched", applied, stopped)
	}
	if _, err := os.Stat(optional); err != nil || f.read(public) != "live-public" || f.read(sensitive) != "live-sensitive" {
		t.Fatal("live state changed")
	}
	if f.journal()["status"] != "failed-before-apply" {
		t.Fatalf("journal = %v", f.journal())
	}
}

func TestRestoreAbsenceRemovesAppearedAuthorityWhenRequested(t *testing.T) {
	f := newFixture(t, "")
	_, _, optional := f.standard("public", "sensitive")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(optional, []byte("appeared"), 0o644))
	_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true, RestoreAbsence: true})
	mustNotFail(t, err)
	if _, err := os.Lstat(optional); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("optional authority survived: %v", err)
	}
}

func TestRestorePreservesExistingSubpathModesInsteadOfFlatteningTree(t *testing.T) {
	f := newFixture(t, "")
	source, destination := f.path("source"), f.path("destination")
	mustNotFail(t, os.Mkdir(source, 0o755))
	mustNotFail(t, os.Mkdir(destination, 0o750))
	mustNotFail(t, os.Chmod(destination, 0o750))
	for name, modes := range map[string][2]os.FileMode{"private.txt": {0o644, 0o600}, "public.txt": {0o600, 0o640}} {
		for index, directory := range []string{source, destination} {
			path := filepath.Join(directory, name)
			mustNotFail(t, os.WriteFile(path, []byte("x"), 0o600))
			mustNotFail(t, os.Chmod(path, modes[index]))
		}
	}
	mustNotFail(t, os.Chmod(source, 0o755))
	authority := authorityFor(t, pathSpec("tree", destination, false, false, "0750"))
	mustNotFail(t, f.m.restorePath(source, destination, authority))
	for name, want := range map[string]os.FileMode{"private.txt": 0o600, "public.txt": 0o640, ".": 0o750} {
		info, err := os.Stat(filepath.Join(destination, name))
		mustNotFail(t, err)
		if info.Mode().Perm() != want {
			t.Errorf("%s mode = %o, want %o", name, info.Mode().Perm(), want)
		}
	}
}

func TestRestoreToAbsentAuthorityUsesRegistryOwnedIdentity(t *testing.T) {
	f := newFixture(t, "")
	f.m.lookup.user = func(name string) (int, error) {
		if name != "service-user" {
			return 0, errors.New("unknown user")
		}
		return 1234, nil
	}
	f.m.lookup.group = func(name string) (int, error) {
		if name != "service-group" {
			return 0, errors.New("unknown group")
		}
		return 2345, nil
	}
	spec := pathSpec("service-state", f.path("missing-destination"), true, false, "0710")
	spec.Owner, spec.Group = str("service-user"), str("service-group")
	authority := authorityFor(t, spec)
	policy, err := f.m.authorityRootPolicy(authority)
	mustNotFail(t, err)
	if policy != (pathPolicy{1234, 2345, 0o710, true}) {
		t.Fatalf("policy = %+v", policy)
	}
	for _, sensitive := range []bool{true, false} {
		bare := Authority{spec: AuthoritySpec{Name: an("x"), Sensitive: sensitive}}
		want := pathPolicy{0, 0, 0o750, sensitive}
		if sensitive {
			want.mode = 0o700
		}
		if got, _ := f.m.authorityRootPolicy(bare); got != want {
			t.Fatalf("default for sensitive=%v = %+v", sensitive, got)
		}
	}
	missingOwner := pathSpec("x", f.path("x"), false, false, "0750")
	missingOwner.Owner = str("nobody-here")
	_, err = f.m.authorityRootPolicy(authorityFor(t, missingOwner))
	mustFail(t, err, "owner does not exist")
	missingGroup := pathSpec("x", f.path("x"), false, false, "0750")
	missingGroup.Owner, missingGroup.Group = str("service-user"), str("nope")
	_, err = f.m.authorityRootPolicy(authorityFor(t, missingGroup))
	mustFail(t, err, "group does not exist")

	source, destination := f.path("source"), f.path("missing-destination")
	mustNotFail(t, os.Mkdir(source, 0o755))
	mustNotFail(t, os.WriteFile(filepath.Join(source, "state.db"), []byte("payload"), 0o644))
	f.m.lookup.user = func(string) (int, error) { return os.Geteuid(), nil }
	f.m.lookup.group = func(string) (int, error) { return os.Getegid(), nil }
	spec.Owner, spec.Group = str("me"), str("mine")
	authority = authorityFor(t, spec)
	mustNotFail(t, f.m.restorePath(source, destination, authority))
	if info, err := os.Stat(destination); err != nil || !info.IsDir() || info.Mode().Perm() != 0o710 {
		t.Fatalf("destination: %v %v", info, err)
	}
}

func TestRestoreRefusesSymlinkDestinationsAndRemovals(t *testing.T) {
	f := newFixture(t, "")
	source := f.write("source", "payload", 0o600)
	target := f.write("target", "keep", 0o600)
	link := f.path("link")
	mustNotFail(t, os.Symlink(target, link))
	if err := f.m.restorePath(source, link, authorityFor(t, pathSpec("x", link, false, false, "0750"))); err == nil {
		t.Fatal("restored over a symlink")
	}
	if err := removePath(link); err == nil {
		t.Fatal("removed a symlink authority")
	}
	if f.read(target) != "keep" {
		t.Fatal("symlink referent changed")
	}
}

func TestExportRefusesBundleAboveRestoreExpansionLimit(t *testing.T) {
	f := newFixture(t, "")
	public := f.path("public")
	mustNotFail(t, os.WriteFile(public, make([]byte, 4096), 0o640))
	sensitive := f.write("sensitive", "secret", 0o600)
	registry := standardRegistry(t, public, sensitive, f.path("missing"))
	f.m.cfg.RegistryJSON = &registry
	f.m.cfg.MaxArchiveBytes = 1024
	_, err := f.m.exportBundle(f.path("too-large.tar.gz"), true, nil)
	mustFail(t, err, "extraction size limit")
	if _, err := os.Stat(f.path("too-large.tar.gz")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("oversized bundle was published")
	}
	entries, _ := os.ReadDir(f.root)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".too-large") {
			t.Fatalf("temporary output %s left behind", entry.Name())
		}
	}
}

func TestMissingRequiredAuthorityMakesBundleIncomplete(t *testing.T) {
	f := newFixture(t, "")
	registry := registryJSON(t, pathSpec("required", f.path("absent"), false, false, "0640"))
	f.m.cfg.RegistryJSON = &registry
	manifest := f.export(f.path("state.tar.gz"), false)
	if manifest.Complete || manifest.Entries[0].Status != StatusMissingRequired {
		t.Fatalf("manifest = %+v", manifest)
	}
	_, err := f.restore(f.path("state.tar.gz"), RestoreOptions{})
	mustFail(t, err, "allow-partial")
}

func TestRestoreRollbackRetentionKeepsNewestBundles(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("one", "two")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	f.m.cfg.RollbackRetainCount = 1
	for _, content := range []string{"a", "b", "c"} {
		mustNotFail(t, os.WriteFile(public, []byte(content), 0o640))
		_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
		mustNotFail(t, err)
	}
	bundles, err := f.m.rollbackFiles()
	mustNotFail(t, err)
	if len(bundles) != 1 {
		t.Fatalf("retained %d rollback bundles", len(bundles))
	}
	inventory, err := f.m.rollbackInventory()
	mustNotFail(t, err)
	if inventory.RetentionCount != 1 || len(inventory.Bundles) != 1 {
		t.Fatalf("inventory = %v", inventory)
	}
}

func TestOnlyARestoreThatRunsRemovesExpiredRollbacks(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("public\n", "sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	tampered := f.path("tampered.tar.gz")
	raw := []byte(f.read(bundle))
	mustNotFail(t, os.WriteFile(tampered, raw[:len(raw)/2], 0o600))
	mustNotFail(t, os.MkdirAll(f.cfg.RollbackRoot, 0o700))
	expired := filepath.Join(f.cfg.RollbackRoot, "rollback-expired.tar.gz")
	mustNotFail(t, os.WriteFile(expired, []byte("old"), 0o600))
	f.m.cfg.RollbackRetainCount = 0

	if _, err := f.restore(bundle, RestoreOptions{ConfirmHost: "wrong-host", IncludeSensitive: true}); err == nil {
		t.Fatal("a restore for another host ran")
	}
	if _, err := f.restore(tampered, RestoreOptions{IncludeSensitive: true}); err == nil {
		t.Fatal("a broken bundle was restored")
	}
	if result, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true}); err != nil || !result.Skipped {
		t.Fatalf("a restore without a difference: %+v, %v", result, err)
	}
	if _, err := os.Stat(expired); err != nil {
		t.Fatalf("a restore that changed nothing removed a rollback: %v", err)
	}

	mustNotFail(t, os.WriteFile(public, []byte("changed\n"), 0o640))
	full := errors.New("full")
	f.m.fn.freeSpace = func(path string, _ int64) error {
		if path != f.cfg.RollbackRoot {
			return nil
		}
		if _, err := os.Stat(expired); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the expired rollback still uses space: %v", err)
		}
		return full
	}
	if _, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true}); !errors.Is(err, full) {
		t.Fatalf("restore = %v", err)
	}
	if f.read(public) != "changed\n" || f.journal()["status"] != "failed" {
		t.Fatalf("a restore without space changed the state: %v", f.journal())
	}
}
