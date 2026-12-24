package nasstate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type member struct {
	name     string
	typeflag byte
	body     string
	mode     int64
	linkname string
	pax      map[string]string
	format   tar.Format
}

func buildTar(t testing.TB, members []member) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, item := range members {
		kind := item.typeflag
		if kind == 0 {
			kind = tar.TypeReg
		}
		mode := item.mode
		if mode == 0 {
			mode = 0o644
		}
		header := &tar.Header{
			Name: item.name, Typeflag: kind, Mode: mode, Size: int64(len(item.body)), Linkname: item.linkname,
			PAXRecords: item.pax, Format: item.format,
		}
		if kind != tar.TypeReg {
			header.Size = 0
		}
		if err := writer.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write([]byte(item.body)); err != nil && kind == tar.TypeReg {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func gzipped(t testing.TB, raw []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func (f *fixture) writeArchive(name string, raw []byte) string {
	f.t.Helper()
	path := f.path(name)
	mustNotFail(f.t, os.WriteFile(path, raw, 0o600))
	return path
}

func (f *fixture) noStagingLeft() {
	f.t.Helper()
	entries, _ := os.ReadDir(f.cfg.RuntimeRoot)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "nas-state-") {
			f.t.Fatalf("staging directory %s was left behind", entry.Name())
		}
	}
}

func TestMemberNameRejectsControlsTraversalAndFilesystemLengthAbuse(t *testing.T) {
	for _, raw := range []string{
		"payload/\x00secret", "payload/line\nbreak", "payload/" + strings.Repeat("a", 256), strings.Repeat("a", 4097), "payload/\xff",
		"", "/abs", "../escape", "a/../b", ".", "a/..", "./payload/x", "payload//x", "payload/./a", "payload/x/", "a/b/..",
	} {
		if _, err := NewMemberName(raw); err == nil || !strings.Contains(err.Error(), "Unsafe bundle path") {
			t.Errorf("%q: error = %v", raw, err)
		}
	}
	for _, raw := range []string{"payload", "payload/x", "payload/" + strings.Repeat("é", 100), "manifest.json"} {
		if got, err := NewMemberName(raw); err != nil || got.String() != raw {
			t.Errorf("%q = %q, %v", raw, got, err)
		}
	}
}

func TestTraversalMemberIsRejectedByValidation(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.writeArchive("malicious.tar.gz", gzipped(t, buildTar(t, []member{{name: "../escape", body: "escape"}})))
	_, err := f.m.expandedBundleSize(bundle)
	mustFail(t, err, "Unsafe bundle path")
	if _, statErr := os.Stat(filepath.Join(f.root, "escape")); statErr == nil {
		t.Fatal("traversal member was written")
	}
}

func TestExportRefusesSourceSymlinkAuthority(t *testing.T) {
	f := newFixture(t, "")
	target := f.write("target", "value", 0o644)
	link := f.path("linked")
	mustNotFail(t, os.Symlink(target, link))
	registry := registryJSON(t, pathSpec("linked", link, false, false, "0750"))
	f.m.cfg.RegistryJSON = &registry
	_, err := f.m.exportBundle(f.path("linked.tar.gz"), false, nil)
	mustFail(t, err, "symlink")
}

func TestTooManyMembersFailBeforeStaging(t *testing.T) {
	f := newFixture(t, "")
	var members []member
	for index := 0; index < 50; index++ {
		members = append(members, member{name: "payload/member-" + strings.Repeat("x", index%3) + string(rune('a'+index%26)) + string(rune('a'+index/26))})
	}
	bundle := f.writeArchive("many.tar.gz", gzipped(t, buildTar(t, members)))
	f.m.cfg.MaxArchiveMembers = 10
	_, err := f.m.expandedBundleSize(bundle)
	mustFail(t, err, "too many archive members")
	f.noStagingLeft()
}

func TestMetadataHeavyHeadersFailClosed(t *testing.T) {
	f := newFixture(t, "")
	raw := buildTar(t, []member{{name: "payload/heavy", body: "y", pax: map[string]string{"comment": strings.Repeat("x", 256*1024)}, format: tar.FormatPAX}})
	_, err := f.m.expandedBundleSize(f.writeArchive("heavy.tar.gz", gzipped(t, raw)))
	mustFail(t, err, "metadata is too large")
	f.noStagingLeft()
}

func TestGNULongNameIsRejected(t *testing.T) {
	f := newFixture(t, "")
	raw := buildTar(t, []member{{name: "payload/" + strings.Repeat("a", 5000), format: tar.FormatGNU}})
	_, err := f.m.expandedBundleSize(f.writeArchive("gnu-long.tar", raw))
	mustFail(t, err, "name is too long")
}

func TestSparseMembersAreUnsupported(t *testing.T) {
	guard := newArchiveGuard(DefaultConfig())
	_, err := guard.check(&tar.Header{Name: "payload/sparse", Typeflag: tar.TypeGNUSparse})
	mustFail(t, err, "unsupported archive object")
	guard = newArchiveGuard(DefaultConfig())
	_, err = guard.check(&tar.Header{Name: "payload/sparse", Typeflag: tar.TypeReg, PAXRecords: map[string]string{"GNU.sparse.major": "1"}})
	mustFail(t, err, "unsupported archive object")
}

func TestHostileArchivesFailClosed(t *testing.T) {
	f := newFixture(t, "")
	good := buildTar(t, []member{{name: "payload/ok", body: "hello"}})
	cases := map[string]struct {
		raw      []byte
		limit    int64
		fragment string
	}{
		"long name": {gzipped(t, buildTar(t, []member{{name: "payload/" + strings.Repeat("a", 5000)}})), 0, "too long"},
		"duplicate": {gzipped(t, buildTar(t, []member{{name: "payload/dup", body: "abc"}, {name: "payload/dup", body: "abc"}})), 0, "duplicate"},
		"unnormalized name": {
			gzipped(t, buildTar(t, []member{{name: "./payload//dup", body: "abc"}})), 0, "Unsafe bundle path",
		},
		"symlink":  {gzipped(t, buildTar(t, []member{{name: "payload/link", typeflag: tar.TypeSymlink, linkname: "payload/target"}})), 0, "unsupported archive object"},
		"hardlink": {gzipped(t, buildTar(t, []member{{name: "payload/link", typeflag: tar.TypeLink, linkname: "payload/target"}})), 0, "unsupported archive object"},
		"device":   {gzipped(t, buildTar(t, []member{{name: "payload/null", typeflag: tar.TypeChar}})), 0, "unsupported archive object"},
		"fifo":     {gzipped(t, buildTar(t, []member{{name: "payload/pipe", typeflag: tar.TypeFifo}})), 0, "unsupported archive object"},
		"truncated": {
			func() []byte { raw := gzipped(t, good); return raw[:len(raw)/2] }(), 0, "truncated or unreadable",
		},
		"oversized": {gzipped(t, buildTar(t, []member{{name: "payload/big", body: strings.Repeat("x", 4096)}})), 1024, "extraction size limit"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			f.m.cfg.MaxArchiveBytes = DefaultConfig().MaxArchiveBytes
			if test.limit != 0 {
				f.m.cfg.MaxArchiveBytes = test.limit
			}
			_, err := f.m.expandedBundleSize(f.writeArchive("hostile.tar.gz", test.raw))
			if !isStateError(err) {
				t.Fatalf("error = %v", err)
			}
			mustFail(t, err, test.fragment)
			f.noStagingLeft()
		})
	}
}

func TestStreamedMembersExceedingTheDecompressedBoundAreRejected(t *testing.T) {
	f := newFixture(t, "")
	f.m.cfg.MaxArchiveBytes, f.m.cfg.MaxArchiveMembers, f.m.cfg.MaxMetadataBytes = 1<<10, 1, 512
	raw := gzipped(t, buildTar(t, []member{{name: "payload/a", body: "x"}, {name: "payload/b", body: strings.Repeat("y", 4<<20)}}))
	_, err := f.m.expandedBundleSize(f.writeArchive("bomb.tar.gz", raw))
	if !isStateError(err) {
		t.Fatalf("error = %v", err)
	}
}

func TestExtractionFailureRemovesTemporaryOutput(t *testing.T) {
	f := newFixture(t, "")
	raw := buildTar(t, []member{{name: "payload/good-a", body: "good"}, {name: "payload/good-b", body: "good-and-long"}})
	truncated := raw[:1024+512+1024-100]
	destination := f.path("destination")
	mustNotFail(t, os.Mkdir(destination, 0o755))
	mustFail(t, f.m.extractUnverified(f.writeArchive("mixed.tar", truncated), destination), "truncated")
	entries, err := os.ReadDir(destination)
	mustNotFail(t, err)
	if len(entries) != 0 {
		t.Fatalf("partial output left behind: %v", entries)
	}
}

func TestExtractionDestinationMustBeDirectory(t *testing.T) {
	f := newFixture(t, "")
	file := f.write("not-a-directory", "x", 0o644)
	bundle := f.writeArchive("ok.tar", buildTar(t, []member{{name: "payload/a", body: "x"}}))
	if err := f.m.extractUnverified(bundle, file); err == nil {
		t.Fatal("extracted into a regular file")
	}
}

func TestExtractionRoundTripPreservesModesAndContent(t *testing.T) {
	f := newFixture(t, "")
	raw := buildTar(t, []member{
		{name: "payload", typeflag: tar.TypeDir, mode: 0o750},
		{name: "payload/x", body: "data", mode: 0o640},
		{name: "payload/sub/", typeflag: tar.TypeDir, mode: 0o700},
		{name: "payload/sub/y", body: "deep", mode: 0o600},
	})
	destination := f.path("out")
	mustNotFail(t, f.m.extractUnverified(f.writeArchive("ok.tar.gz", gzipped(t, raw)), destination))
	for name, mode := range map[string]os.FileMode{"payload": 0o750, "payload/x": 0o640, "payload/sub": 0o700, "payload/sub/y": 0o600} {
		info, err := os.Stat(filepath.Join(destination, name))
		mustNotFail(t, err)
		if info.Mode().Perm() != mode {
			t.Errorf("%s mode = %o, want %o", name, info.Mode().Perm(), mode)
		}
	}
	if got := f.read(filepath.Join(destination, "payload/sub/y")); got != "deep" {
		t.Fatalf("content = %q", got)
	}
}

func TestBzip2AndPlainArchivesAreReadable(t *testing.T) {
	f := newFixture(t, "")
	const bzipped = "QlpoOTFBWSZTWUqDVuoAAJX7gMqQBABAAP+ACEB2ZN4wCAggAHQSkjCAAAAHqCSkAyNAAAA+2a6phEkA2RJCKX8Eg4KK2EJKIQwCuBP0LXEKohB4wEMMYxCluLIX8uczJ87ZLmxIVHZKQ1ODRV6PBRge9vlFFPiMW4RA/F3JFOFCQSoNW6g="
	raw, err := base64.StdEncoding.DecodeString(bzipped)
	mustNotFail(t, err)
	for name, content := range map[string][]byte{
		"bz2": raw,
		"tar": buildTar(t, []member{{name: "payload", typeflag: tar.TypeDir, mode: 0o750}, {name: "payload/hello", body: "hello bzip2\n"}}),
	} {
		t.Run(name, func(t *testing.T) {
			destination := f.path("out-" + name)
			mustNotFail(t, f.m.extractUnverified(f.writeArchive(name+".tar", content), destination))
			if got := f.read(filepath.Join(destination, "payload/hello")); got != "hello bzip2\n" {
				t.Fatalf("content = %q", got)
			}
		})
	}
}

func TestXZArchivesAreRejectedCleanly(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.writeArchive("bundle.tar.xz", []byte{0xfd, '7', 'z', 'X', 'Z', 0, 1, 2, 3})
	_, err := f.m.validateBundle(bundle)
	mustFail(t, err, "Unable to inspect state bundle")
}

func TestExportedBundleIsDeterministicGzipTarOfRootOwnedMembers(t *testing.T) {
	f := newFixture(t, "")
	public := f.write("public", "x", 0o640)
	_ = public
	registry := standardRegistry(t, f.path("public"), f.path("sensitive"), f.path("missing"))
	f.m.cfg.RegistryJSON = &registry
	output := f.path("state.tar.gz")
	f.export(output, false)
	file, err := os.Open(output)
	mustNotFail(t, err)
	defer file.Close()
	zipped, err := gzip.NewReader(file)
	mustNotFail(t, err)
	reader := tar.NewReader(zipped)
	var names []string
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		mustNotFail(t, err)
		names = append(names, header.Name)
		if header.Uid != 0 || header.Gid != 0 || header.Uname != "root" || header.Gname != "root" || header.Mode&^0o777 != 0 {
			t.Errorf("%s ownership/mode = %d:%d %s:%s %o", header.Name, header.Uid, header.Gid, header.Uname, header.Gname, header.Mode)
		}
	}
	want := []string{"manifest.json", "payload/", "payload/public"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("members = %v, want %v", names, want)
	}
}

// repack extracts a valid bundle, lets edit change the staging tree, and
// writes the result back as a bundle.
func (f *fixture) repack(bundle string, edit func(staging string)) string {
	f.t.Helper()
	staging := f.path("repack-staging")
	removeTree(staging)
	mustNotFail(f.t, f.m.extractUnverified(bundle, staging))
	edit(staging)
	output := f.path("repacked.tar.gz")
	var members []member
	mustNotFail(f.t, filepath.WalkDir(staging, func(path string, entry os.DirEntry, err error) error {
		if err != nil || path == staging {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(staging, path)
		item := member{name: filepath.ToSlash(relative), mode: int64(info.Mode().Perm())}
		if info.IsDir() {
			item.typeflag, item.name = tar.TypeDir, item.name+"/"
		} else {
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			item.body = string(raw)
		}
		members = append(members, item)
		return nil
	}))
	mustNotFail(f.t, os.WriteFile(output, gzipped(f.t, buildTar(f.t, members)), 0o600))
	return output
}

func (f *fixture) manifestPath(staging string) string { return filepath.Join(staging, BundleManifest) }

// rewriteRaw edits the manifest as untyped JSON, without re-signing.
func (f *fixture) rewriteRaw(staging string, edit func(manifest map[string]any)) {
	f.t.Helper()
	var manifest map[string]any
	mustNotFail(f.t, json.Unmarshal([]byte(f.read(f.manifestPath(staging))), &manifest))
	edit(manifest)
	encoded, err := json.Marshal(manifest)
	mustNotFail(f.t, err)
	mustNotFail(f.t, os.WriteFile(f.manifestPath(staging), encoded, 0o600))
}

// rewriteTyped edits the decoded manifest and optionally signs the result.
func (f *fixture) rewriteTyped(staging string, resign bool, edit func(manifest *Manifest)) {
	f.t.Helper()
	manifest, err := decodeManifest([]byte(f.read(f.manifestPath(staging))))
	mustNotFail(f.t, err)
	edit(&manifest)
	if resign {
		manifest.Signature, err = f.m.sign(manifest)
		mustNotFail(f.t, err)
	}
	encoded, err := json.Marshal(manifest)
	mustNotFail(f.t, err)
	mustNotFail(f.t, os.WriteFile(f.manifestPath(staging), encoded, 0o600))
}

func (f *fixture) signedBundle() string {
	f.t.Helper()
	f.write("public", "public", 0o644)
	f.write("sensitive", "sensitive", 0o600)
	registry := standardRegistry(f.t, f.path("public"), f.path("sensitive"), f.path("optional"))
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("valid.tar.gz")
	f.export(bundle, true)
	return bundle
}

func TestValidationRejectsForgedCompletenessAndMissingAuthorities(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	forged := f.repack(bundle, func(staging string) {
		f.rewriteTyped(staging, true, func(m *Manifest) { m.Entries, m.Complete = []Entry{}, true })
	})
	_, err := f.m.validateBundle(forged)
	mustFail(t, err, "exact authority set")
}

func TestSignedBundleRejectsManifestTampering(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	tampered := f.repack(bundle, func(staging string) {
		f.rewriteTyped(staging, false, func(m *Manifest) { m.Complete = !m.Complete })
	})
	_, err := f.m.validateBundle(tampered)
	mustFail(t, err, "bundle authentication failed")
}

func TestManifestMustBeTheFirstArchiveMember(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	reordered := f.repack(bundle, func(staging string) {
		mustNotFail(t, os.WriteFile(filepath.Join(staging, "a-first"), []byte("x"), 0o600))
	})
	_, err := f.m.validateBundle(reordered)
	mustFail(t, err, "first archive member")
}

func TestManifestDecodingRejectsLooseInput(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	cases := map[string]func(manifest map[string]any){
		"extra field":        func(m map[string]any) { m["extra"] = 1 },
		"missing field":      func(m map[string]any) { delete(m, "hostName") },
		"null field":         func(m map[string]any) { m["hostName"] = nil },
		"string integer":     func(m map[string]any) { m["createdAt"] = "now" },
		"float integer":      func(m map[string]any) { m["createdAt"] = 1.5 },
		"boolean integer":    func(m map[string]any) { m["schemaVersion"] = true },
		"integer boolean":    func(m map[string]any) { m["complete"] = 1 },
		"bad epoch":          func(m map[string]any) { m["snapshotEpoch"] = "zz" },
		"uppercase digest":   func(m map[string]any) { m["registryDigest"] = strings.Repeat("A", 64) },
		"empty unit":         func(m map[string]any) { m["quiescedUnits"] = []any{""} },
		"unit with space":    func(m map[string]any) { m["quiescedUnits"] = []any{"a b"} },
		"unknown status":     func(m map[string]any) { m["entries"].([]any)[0].(map[string]any)["status"] = "weird" },
		"entry extra":        func(m map[string]any) { m["entries"].([]any)[0].(map[string]any)["extra"] = 1 },
		"entry missing":      func(m map[string]any) { delete(m["entries"].([]any)[0].(map[string]any), "digest") },
		"entry null name":    func(m map[string]any) { m["entries"].([]any)[0].(map[string]any)["name"] = nil },
		"bad entry name":     func(m map[string]any) { m["entries"].([]any)[0].(map[string]any)["name"] = "BAD" },
		"traversal payload":  func(m map[string]any) { m["entries"].([]any)[0].(map[string]any)["payload"] = "../x" },
		"entries not a list": func(m map[string]any) { m["entries"] = "none" },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			changed := f.repack(bundle, func(staging string) { f.rewriteRaw(staging, edit) })
			_, err := f.m.validateBundle(changed)
			if !isStateError(err) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestManifestSemanticRulesAreEnforcedAfterSignatureChecks(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	cases := map[string]struct {
		edit     func(m *Manifest)
		fragment string
	}{
		"schema version":        {func(m *Manifest) { m.SchemaVersion = 3 }, "Unsupported state bundle schema"},
		"timestamps":            {func(m *Manifest) { m.SnapshotCompletedAt = m.SnapshotStartedAt - 1 }, "timestamps"},
		"duplicate units":       {func(m *Manifest) { m.QuiescedUnits = []UnitName{unit("a.service"), unit("a.service")} }, "duplicates"},
		"signature algorithm":   {func(m *Manifest) { m.SignatureAlgorithm = "md5" }, "authentication metadata"},
		"registry digest":       {func(m *Manifest) { m.RegistryDigest, _ = NewDigest(strings.Repeat("0", 64)) }, "does not match this appliance"},
		"unknown authority":     {func(m *Manifest) { m.Entries[0].Name = an("nope") }, "order"},
		"changed source":        {func(m *Manifest) { m.Entries[0].Source = "/etc" }, "contract changed"},
		"captured without data": {func(m *Manifest) { m.Entries[0].Digest = nil }, "incomplete"},
		"non-canonical payload": {func(m *Manifest) { m.Entries[0].Payload = memberOf("payload/other") }, "not canonical"},
		"comparison on path":    {func(m *Manifest) { d, _ := NewDigest(strings.Repeat("1", 64)); m.Entries[0].ComparisonDigest = &d }, "comparison digest"},
		"checksum":              {func(m *Manifest) { d, _ := NewDigest(strings.Repeat("1", 64)); m.Entries[0].Digest = &d }, "checksum failed"},
		"uncaptured metadata":   {func(m *Manifest) { d, _ := NewDigest(strings.Repeat("1", 64)); m.Entries[2].Digest = &d }, "payload metadata"},
		"required absent": {func(m *Manifest) {
			e := &m.Entries[0]
			e.Status, e.Payload, e.Digest, m.Complete = StatusAbsent, nil, nil, true
		}, "cannot be represented as absent"},
		"nonsensitive omission": {func(m *Manifest) {
			e := &m.Entries[0]
			e.Status, e.Payload, e.Digest = StatusOmittedSensitive, nil, nil
		}, "cannot be omitted as sensitive"},
		"sensitive without flag": {func(m *Manifest) { m.IncludeSensitive = false }, "includeSensitive is false"},
		"completeness":           {func(m *Manifest) { m.Complete = false }, "completeness"},
		"identity":               {func(m *Manifest) { m.HostName = "" }, "identity fields"},
		"order":                  {func(m *Manifest) { m.Entries[0], m.Entries[1] = m.Entries[1], m.Entries[0] }, "order"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			changed := f.repack(bundle, func(staging string) { f.rewriteTyped(staging, true, test.edit) })
			_, err := f.m.validateBundle(changed)
			if !isStateError(err) {
				t.Fatalf("error = %v", err)
			}
			mustFail(t, err, test.fragment)
		})
	}
}

func unit(name string) UnitName {
	value, err := NewUnitName(name)
	if err != nil {
		panic(err)
	}
	return value
}

func TestPayloadLayoutIsEnforced(t *testing.T) {
	f := newFixture(t, "")
	f.write("public", "public", 0o644)
	registry := registryJSON(t, pathSpec("public", f.path("public"), false, false, "0640"))
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("valid.tar.gz")
	f.export(bundle, false)
	cases := map[string]struct {
		edit     func(staging string)
		fragment string
	}{
		"extra top-level": {func(s string) { mustNotFail(t, os.WriteFile(filepath.Join(s, "zextra"), []byte("x"), 0o600)) }, "unmanifested top-level"},
		"extra payload":   {func(s string) { mustNotFail(t, os.WriteFile(filepath.Join(s, "payload", "extra"), []byte("x"), 0o600)) }, "payload set"},
		"missing payload": {func(s string) { mustNotFail(t, os.Remove(filepath.Join(s, "payload", "public"))) }, "checksum failed"},
		"changed payload": {func(s string) {
			mustNotFail(t, os.WriteFile(filepath.Join(s, "payload", "public"), []byte("other"), 0o640))
		}, "checksum failed"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			changed := f.repack(bundle, test.edit)
			_, err := f.m.validateBundle(changed)
			mustFail(t, err, test.fragment)
		})
	}
}

func TestBadSignatureCausesNoRestoreMutation(t *testing.T) {
	f := newFixture(t, "")
	public := f.write("public.txt", "original\n", 0o644)
	secret := f.write("sensitive.txt", "original-secret\n", 0o600)
	registry := standardRegistry(t, public, secret, f.path("missing"))
	f.m.cfg.RegistryJSON = &registry
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	tampered := f.repack(bundle, func(staging string) {
		f.rewriteTyped(staging, false, func(m *Manifest) { m.Entries[0].Digest = digestOf(strings.Repeat("0", 64)) })
	})
	_, err := f.restore(tampered, RestoreOptions{IncludeSensitive: true})
	mustFail(t, err, "bundle authentication failed")
	if f.read(public) != "original\n" || f.read(secret) != "original-secret\n" {
		t.Fatal("restore mutated state from a forged bundle")
	}
}

func TestExtractionOnlyHappensAfterSignatureVerification(t *testing.T) {
	f := newFixture(t, "")
	bundle := f.signedBundle()
	tampered := f.repack(bundle, func(staging string) {
		f.rewriteTyped(staging, false, func(m *Manifest) { m.HostName = "attacker" })
	})
	destination := f.path("never-extracted")
	_, err := f.m.stageBundle(tampered, destination)
	mustFail(t, err, "bundle authentication failed")
	if _, statErr := os.Stat(destination); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("an unverified bundle was extracted")
	}
}

func TestAdversarialPathPayloadsAreNeverAdmittedAsEscapingNames(t *testing.T) {
	for _, raw := range []string{
		"../etc/shadow", "../../../../root/.ssh/authorized_keys", "/etc/passwd", "..\\..\\Windows\\System32", "./.././../etc/passwd",
		"..\x00/etc/passwd", "payload/../../x", "payload/..", "payload/./../x", "payload//..//x",
	} {
		name, err := NewMemberName(raw)
		if err != nil {
			continue
		}
		for _, part := range strings.Split(name.String(), "/") {
			if part == ".." || part == "" || part == "." {
				t.Errorf("%q admitted as %q", raw, name)
			}
		}
		if strings.HasPrefix(name.String(), "/") {
			t.Errorf("%q admitted as absolute %q", raw, name)
		}
	}
}

func TestDirectoryAndFileOfOneNameAreDuplicates(t *testing.T) {
	guard := newArchiveGuard(DefaultConfig())
	name, err := guard.check(&tar.Header{Name: "payload/x/", Typeflag: tar.TypeDir})
	mustNotFail(t, err)
	if name.String() != "payload/x" {
		t.Fatalf("directory name = %q", name)
	}
	_, err = guard.check(&tar.Header{Name: "payload/x", Typeflag: tar.TypeReg})
	mustFail(t, err, "duplicate path")
	_, err = guard.check(&tar.Header{Name: "payload/y/", Typeflag: tar.TypeReg})
	mustFail(t, err, "Unsafe bundle path")
}

func TestUnknownAuthorityIsNotResolved(t *testing.T) {
	f := newFixture(t, "")
	f.write("public", "public", 0o644)
	registry := registryJSON(t, pathSpec("public", f.path("public"), false, false, "0640"))
	f.m.cfg.RegistryJSON = &registry
	index, err := f.m.registryByName()
	mustNotFail(t, err)
	authority, err := index.lookup(an("public"))
	mustNotFail(t, err)
	if authority.Source() != f.path("public") {
		t.Fatalf("source = %q", authority.Source())
	}
	_, err = index.lookup(an("unknown"))
	mustFail(t, err, "not in the registry")
}

// A rotated key must refuse old bundles and change nothing; the old key from
// the KeePassXC history opens them again.
func TestBundleOpensOnlyWithTheKeyThatMadeIt(t *testing.T) {
	f := newFixture(t, "")
	public, _, _ := f.standard("bundle\n", "sensitive\n")
	bundle := f.path("state.tar.gz")
	f.export(bundle, true)
	mustNotFail(t, os.WriteFile(public, []byte("live\n"), 0o640))
	restore := func() error {
		_, err := f.restore(bundle, RestoreOptions{IncludeSensitive: true})
		return err
	}
	original := f.read(f.cfg.SigningKeyPath)

	mustNotFail(t, os.Remove(f.cfg.SigningKeyPath))
	mustFail(t, restore(), "authentication key is unavailable")
	mustNotFail(t, os.WriteFile(f.cfg.SigningKeyPath, []byte(strings.Repeat("cd", 32)+"\n"), 0o600))
	mustFail(t, restore(), "bundle authentication failed")
	if f.read(public) != "live\n" {
		t.Fatal("a refused bundle changed the state")
	}
	replacement := f.path("rotated.tar.gz")
	f.export(replacement, true)
	_, err := f.m.validateBundle(replacement)
	mustNotFail(t, err)

	mustNotFail(t, os.WriteFile(f.cfg.SigningKeyPath, []byte(original), 0o600))
	_, err = f.m.validateBundle(replacement)
	mustFail(t, err, "bundle authentication failed")
	mustNotFail(t, restore())
	if f.read(public) != "bundle\n" {
		t.Fatalf("public = %q", f.read(public))
	}
}
