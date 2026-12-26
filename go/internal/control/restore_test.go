package control

import (
	"cmp"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
)

// restoreFixture is an applied application with data and a restored backup.
type restoreFixture struct {
	t       *testing.T
	root    string
	control Control
}

func (fixture restoreFixture) path(name string) string { return filepath.Join(fixture.root, name) }

func (fixture restoreFixture) write(name, content string) {
	fixture.t.Helper()
	path := fixture.path(name)
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(content), 0o700)); err != nil { // #nosec G306 -- some are scripts
		fixture.t.Fatal(err)
	}
}

func newRestoreFixture(t *testing.T) restoreFixture {
	t.Helper()
	fixture := restoreFixture{t: t, root: t.TempDir()}
	copyTool, err := exec.LookPath("cp")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := filepath.Abs(cmp.Or(os.Getenv("NAS_V2_TEST_SCHEMA"), "../../../schemas/managed-services-v3.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	fixture.write("services.yaml", `schemaVersion: 3
storageResources:
  data:
    # Where the records are.
    path: `+fixture.path("data")+`
    stateClass: authoritative
    backup: {enabled: true, consistency: filesystem}
services: {}
`)
	fixture.write("data/record", "present")
	fixture.write("backup"+fixture.path("data")+"/record", "saved")
	fixture.write("backup/recovery-set.json", `{"schemaVersion":1,"createdAt":"2026-01-02T03:04:05Z","system":{"desiredRevision":"old"},
"parts":[{"name":"x"}],"applications":[{"id":"data","consistency":"filesystem","data":"`+fixture.path("data")+`",
"writers":[{"application":"app","image":"app:1","imageId":"`+strings.Repeat("1", 64)+`"}]}]}`)
	fixture.write("applied/plan.json", `{"desiredRevision":"new"}`)
	fixture.write("podman", "#!/bin/sh\ncat "+fixture.path("image")+"\n")
	// Starting the unit applies the path that the desired state names. A failure
	// brings the last desired state back, as the guard does.
	fixture.write("systemctl", `#!/bin/sh
cd `+fixture.root+`
[ "$1" = start ] || exit 0
[ ! -e fail ] || { cp services.before services.yaml; exit 1; }
path=$(sed -n 's/^ *path: //p' services.yaml)
printf '{"schemaVersion":1,"resources":[{"id":"data","scope":"system","consistency":"filesystem","path":"%s","writers":[{"application":"app","image":"app:%s"}]}]}' \
  "$path" "$(cat version)" > applied/backup-resources.json
`)
	fixture.runs("1")
	fixture.control = Control{
		Options:   compiler.Options{Spec: fixture.path("services.yaml"), Schema: schema},
		Systemctl: fixture.path("systemctl"), journalctl: "false", unit: "x.service",
		restore: appbackup.Restore{Applied: fixture.path("applied"), RecoverySet: "/recovery-set.json",
			Record: fixture.path("state/restore.json"), Podman: fixture.path("podman"), Copy: copyTool},
	}
	fixture.apply()
	return fixture
}

func (fixture restoreFixture) runs(version string) {
	fixture.write("version", version)
	fixture.write("image", strings.Repeat(version, 64))
}

func (fixture restoreFixture) apply() {
	fixture.t.Helper()
	if err := exec.Command(fixture.path("systemctl"), "start").Run(); err != nil { // #nosec G204 -- the script of this fixture
		fixture.t.Fatal(err)
	}
}

func (fixture restoreFixture) restore(accepted bool) error {
	_, err := fixture.control.restoreData(fixture.t.Context(), "data", fixture.path("backup"), accepted)
	return err
}

// used returns the record that the application reads now.
func (fixture restoreFixture) used() string {
	fixture.t.Helper()
	resources, err := fixture.control.desiredStorage()
	if err != nil {
		fixture.t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(storagePlace(resources, "data").Path, "record"))
	if err != nil {
		fixture.t.Fatal(err)
	}
	return string(raw)
}

func (fixture restoreFixture) copies() []string {
	fixture.t.Helper()
	copies, err := filepath.Glob(fixture.path("data.copy-*"))
	if err != nil {
		fixture.t.Fatal(err)
	}
	return copies
}

func (fixture restoreFixture) expect(err error, want string) {
	fixture.t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		fixture.t.Fatalf("want %q, got %v", want, err)
	}
}

func TestRestoreRefusesDataOfAnotherVersionUntilItIsAccepted(t *testing.T) {
	fixture := newRestoreFixture(t)
	fixture.runs("2")
	fixture.apply()
	err := fixture.restore(false)
	fixture.expect(err, "app wrote the backup with app:1 (build 111111111111) and runs app:2 (build 222222222222); the desired state was revision old and is new. Nothing was replaced")
	if fixture.used() != "present" || len(fixture.copies()) != 0 {
		t.Fatal("a refused restore changed the data")
	}
	fixture.expect(fixture.restore(true), "")
	raw, err := os.ReadFile(fixture.path("services.yaml"))
	if err != nil || !strings.Contains(string(raw), "# Where the records are.") {
		t.Fatalf("the comment of the operator is lost: %s, %v", raw, err)
	}
	previous, err := os.ReadFile(fixture.path("data/record"))
	if fixture.used() != "saved" || err != nil || string(previous) != "present" {
		t.Fatalf("restored %q beside %q, %v", fixture.used(), previous, err)
	}
	last, err := fixture.control.reviewData(t.Context(), nil)
	if err != nil || !strings.Contains(last["last"].(*appbackup.Outcome).Message, "uses the restored data") {
		t.Fatalf("%v, %v", last, err)
	}
}

func TestRestoreProvesTheVersion(t *testing.T) {
	fixture := newRestoreFixture(t)
	fixture.expect(fixture.restore(false), "")
	if fixture.used() != "saved" {
		t.Fatal("the data of the same version was not restored")
	}
	// The same name can stand for a newer build.
	fixture.write("image", strings.Repeat("3", 64))
	fixture.expect(fixture.restore(false), "belongs to another version")
	// A directory that is no backup says nothing about its origin.
	_, err := fixture.control.restoreData(t.Context(), "data", filepath.Join(fixture.path("backup"), fixture.path("data")), false)
	fixture.expect(err, "is not proven")
	if err := os.Remove(fixture.path("backup/recovery-set.json")); err != nil {
		t.Fatal(err)
	}
	fixture.expect(fixture.restore(true), "without its description")
	_, err = fixture.control.restoreData(t.Context(), "data", fixture.root, true)
	fixture.expect(err, "holds the present data")
}

func TestFailedRestoreKeepsThePreviousData(t *testing.T) {
	fixture := newRestoreFixture(t)
	original := fixture.control.restore.Copy
	fixture.write("cp", "#!/bin/sh\necho full >&2\nexit 1\n")
	fixture.control.restore.Copy = fixture.path("cp")
	fixture.expect(fixture.restore(false), "full")
	if fixture.used() != "present" || len(fixture.copies()) != 0 {
		t.Fatal("a failed copy left something")
	}
	fixture.control.restore.Copy = original

	raw, err := os.ReadFile(fixture.path("services.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	fixture.write("services.before", string(raw))
	fixture.write("fail", "")
	err = fixture.restore(false)
	fixture.expect(err, "review-data says which data is in use")
	if !errors.As(err, new(editor.UncertainError)) || fixture.used() != "present" {
		t.Fatalf("%q, %v", fixture.used(), err)
	}
	if err := os.Remove(fixture.path("fail")); err != nil {
		t.Fatal(err)
	}
	// The copy was complete, so an application may have used it. It stays.
	left := fixture.copies()
	if len(left) != 1 {
		t.Fatalf("copies: %q", left)
	}
	if err := os.Rename(left[0], fixture.path("kept")); err != nil {
		t.Fatal(err)
	}
	result, err := fixture.control.restoreData(t.Context(), "data", fixture.path("backup"), false)
	fixture.expect(err, "")
	earlier, _ := result["earlier"].(*appbackup.Outcome)
	if earlier == nil || !strings.Contains(earlier.Message, "uses the previous data") || !strings.Contains(earlier.Message, "stays in "+left[0]) || fixture.used() != "saved" {
		t.Fatalf("%v", result)
	}
}

func TestInterruptedRestoreIsSettledByTheNextOne(t *testing.T) {
	fixture := newRestoreFixture(t)
	partial := fixture.path("data.copy-20260102T030405Z")
	record := func(complete string) {
		fixture.write("state/restore.json", `{"schemaVersion":1,"resource":"data","complete":`+complete+`,"previous":{"path":"`+
			fixture.path("data")+`"},"restored":{"path":"`+partial+`"}}`)
	}
	fixture.write(filepath.Base(partial)+"/half", "")
	record("false")
	last, err := fixture.control.reviewData(t.Context(), nil)
	if err != nil || last["last"].(*appbackup.Outcome).InUse != "previous" || len(fixture.copies()) != 1 {
		t.Fatalf("%v, %v", last, err)
	}
	// The report of the earlier run also reaches an operator whose new one fails.
	fixture.runs("2")
	fixture.apply()
	err = fixture.restore(false)
	fixture.expect(err, "belongs to another version")
	fixture.expect(err, "The last restore of data did not take effect: the application uses the previous data in "+fixture.path("data"))
	if len(fixture.copies()) != 0 || fixture.used() != "present" {
		t.Fatalf("left: %q", fixture.copies())
	}

	// Interrupted between the change of the desired state and the apply.
	fixture.write(filepath.Base(partial)+"/record", "saved")
	record("true")
	if _, err := editor.Rewrite(fixture.control.Options, "", nil, map[string]editor.Move{
		"data": {Previous: appbackup.Place{Path: fixture.path("data")}, Next: appbackup.Place{Path: partial}}}); err != nil {
		t.Fatal(err)
	}
	fixture.expect(fixture.restore(true), "this state is not applied yet")
	if fixture.used() != "saved" || len(fixture.copies()) != 1 {
		t.Fatal("the restored data was touched")
	}
	fixture.apply()
	fixture.expect(fixture.restore(true), "")

	// A place that the record cannot have made is never removed.
	fixture.write("state/restore.json", `{"schemaVersion":1,"resource":"data","previous":{"path":"`+
		storageOf(fixture)+`"},"restored":{"path":"`+fixture.path("backup")+`"}}`)
	fixture.expect(fixture.restore(true), "unsupported content")
}

func storageOf(fixture restoreFixture) string {
	resources, err := fixture.control.desiredStorage()
	if err != nil {
		fixture.t.Fatal(err)
	}
	return storagePlace(resources, "data").Path
}

func TestRestoreRefusesASharedDirectory(t *testing.T) {
	resources := map[string]any{"a": map[string]any{"path": "/srv/a"}, "b": map[string]any{"path": "/srv/a/b"}, "c": map[string]any{"path": "/srv/ab"}}
	if checkPlace(resources, "a") == nil || checkPlace(resources, "b") == nil || checkPlace(resources, "c") != nil {
		t.Fatal("shared directories are not told apart")
	}
}
