package desiredstate

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
)

const monolith = `# header
schemaVersion: 3
generation: 4
services:
  # photos for the family
  photos:
    name: Photos
    storage:
      - {resource: photos-data, mountPath: /data}
      - {resource: media, mountPath: /media}
    credentials:
      - {credential: photos-key, use: file}
  music:
    name: Music
    storage:
      - {resource: media, mountPath: /media}
storageResources:
  photos-data: {path: /tank/photos, stateClass: authoritative}
  media: {path: /tank/media, stateClass: authoritative}
  unused: {path: /tank/unused, stateClass: cache}
credentials:
  photos-key: {path: /run/key}
`

func single(t *testing.T, content string) Snapshot {
	t.Helper()
	path := filepath.Join(t.TempDir(), "services.yaml")
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	snapshot, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func split(t *testing.T, files Files) Snapshot {
	t.Helper()
	snapshot, err := Create(filepath.Join(t.TempDir(), "services"), files, os.Getegid())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func document(t *testing.T, files Files) map[string]any {
	t.Helper()
	result, err := appspec.ParseFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestSplitGivesEachServiceItsOwnFile(t *testing.T) {
	before := single(t, monolith)
	files, err := before.SplitByApplication()
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string][]string{
		"photos.yaml": {"photos:", "photos-data:", "photos-key:", "# photos for the family"},
		"music.yaml":  {"music:"},
		"shared.yaml": {"media:", "unused:", "generation: 4"},
	}
	if len(files) != len(owners) {
		t.Fatalf("%q", files)
	}
	for name, contents := range owners {
		for _, content := range contents {
			if !strings.Contains(string(files[name]), content) {
				t.Errorf("%s has no %q:\n%s", name, content, files[name])
			}
		}
	}
	after, err := before.Replace(files)
	if err != nil {
		t.Fatal(err)
	}
	if !after.Split || !reflect.DeepEqual(document(t, before.Files), document(t, after.Files)) || after.Revision() == before.Revision() {
		t.Fatal("split changed the desired state or kept its revision")
	}
	if info, err := os.Stat(after.path); err != nil || info.Mode().Perm() != 0o750 {
		t.Fatalf("%v %v", info, err)
	}
	if info, err := os.Stat(filepath.Join(after.path, "photos.yaml")); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", info, err)
	}
	if entries, err := os.ReadDir(filepath.Dir(after.path)); err != nil || len(entries) != 1 {
		t.Fatalf("staging was left behind: %v %v", entries, err)
	}
}

func TestSplitExpandsAnchorsThatCrossFiles(t *testing.T) {
	before := single(t, "schemaVersion: 3\nservices:\n  a: {name: A, runtime: &shared {type: oci}}\n  b: {name: B, runtime: *shared}\n")
	files, err := before.SplitByApplication()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(document(t, before.Files), document(t, files)) {
		t.Fatalf("%q", files)
	}
}

func TestDistributeKeepsUnchangedFiles(t *testing.T) {
	current := split(t, Files{
		"apps.yaml":  []byte("# two apps on purpose\nschemaVersion: 3\nservices: {a: {name: A}, b: {name: B}}\n"),
		"media.yaml": []byte("# notes\nschemaVersion: 3\nservices: {c: {name: C}}\n"),
	})
	next := document(t, current.Files)
	services := next["services"].(map[string]any)
	delete(services, "c")
	services["d"] = map[string]any{"name": "D"}
	files, err := current.Distribute(next)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 || string(files["apps.yaml"]) != string(current.Files["apps.yaml"]) || files["d.yaml"] == nil {
		t.Fatalf("%q", files)
	}
}

func TestDuplicateOwnersAreRejected(t *testing.T) {
	for name, files := range map[string]Files{
		"service":  {"a.yaml": []byte("schemaVersion: 3\nservices: {x: {name: A}}\n"), "b.yaml": []byte("schemaVersion: 3\nservices: {x: {name: B}}\n")},
		"scalar":   {"a.yaml": []byte("schemaVersion: 3\ngeneration: 1\n"), "b.yaml": []byte("schemaVersion: 3\ngeneration: 1\n")},
		"version":  {"a.yaml": []byte("schemaVersion: 3\n"), "b.yaml": []byte("schemaVersion: 2\n")},
		"unmarked": {"a.yaml": []byte("schemaVersion: 3\n"), "b.yaml": []byte("services: {}\n")},
		"section":  {"a.yaml": []byte("schemaVersion: 3\nservices: {x: {}}\n"), "b.yaml": []byte("schemaVersion: 3\nservices: null\n")},
	} {
		if result, err := appspec.ParseFiles(files); err == nil {
			t.Errorf("%s: accepted %v", name, result)
		}
	}
}

func TestReadIgnoresWhatIsNoApplicationFile(t *testing.T) {
	for name, prepare := range map[string]func(string) error{
		"wrong extension": func(d string) error { return os.WriteFile(filepath.Join(d, "b.yml"), nil, 0o600) },
		"upper case":      func(d string) error { return os.WriteFile(filepath.Join(d, "B.yaml"), nil, 0o600) },
		"symbolic link":   func(d string) error { return os.Symlink("a.yaml", filepath.Join(d, "b.yaml")) },
		"directory":       func(d string) error { return os.Mkdir(filepath.Join(d, "b.yaml"), 0o700) },
	} {
		current := split(t, Files{"a.yaml": []byte("schemaVersion: 3\n")})
		for _, other := range []string{".a.yaml.swp", "a.yaml.bak"} {
			if err := os.WriteFile(filepath.Join(current.path, other), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if snapshot, err := Read(current.path); err != nil || !slices.Equal(snapshot.Ignored, []string{"a.yaml.bak"}) {
			t.Fatalf("ignored %v: %v", snapshot.Ignored, err)
		}
		if err := prepare(current.path); err != nil {
			t.Fatal(err)
		}
		if snapshot, err := Read(current.path); err != nil || len(snapshot.Ignored) != 2 || !snapshot.Files.Equal(current.Files) {
			t.Errorf("%s: read %+v, %v", name, snapshot, err)
		}
	}
	link := filepath.Join(t.TempDir(), "services")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err == nil {
		t.Error("a symbolic link was accepted as the authority")
	}
}

func TestReplaceNeedsTheUnchangedSnapshot(t *testing.T) {
	current := split(t, Files{"a.yaml": []byte("schemaVersion: 3\n"), "b.yaml": []byte("schemaVersion: 3\n")})
	if err := os.WriteFile(filepath.Join(current.path, "b.yaml"), []byte("schemaVersion: 3\n# operator\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := current.Replace(Files{"a.yaml": []byte("schemaVersion: 3\n# tool\n")}); err == nil {
		t.Fatal("an operator edit was overwritten")
	}
	for _, next := range []Files{{}, {"../a.yaml": nil}, {"A.yaml": nil}, {".a.yaml": nil}} {
		if _, err := current.Replace(next); err == nil {
			t.Errorf("accepted %q", next)
		}
	}
}

// A state restore exchanges the whole directory while others read it.
func TestReadSeesOneVersionWhileARestoreExchangesTheDirectory(t *testing.T) {
	version := func(name string) Files {
		return Files{"a.yaml": []byte("# " + name + "\n"), "b.yaml": []byte("# " + name + "\n")}
	}
	live, other := split(t, version("one")), split(t, version("two"))
	exchange := func() {
		if err := unix.Renameat2(unix.AT_FDCWD, live.path, unix.AT_FDCWD, other.path, unix.RENAME_EXCHANGE); err != nil {
			t.Error(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 500 {
			exchange()
		}
	}()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
		}
		got, err := Read(live.path)
		if errors.Is(err, errReplaced) {
			continue
		}
		if err != nil || !got.Files.Equal(version("one")) && !got.Files.Equal(version("two")) {
			t.Fatalf("%v %q", err, got.Files)
		}
	}
	stale, err := Read(live.path)
	if err != nil {
		t.Fatal(err)
	}
	exchange()
	if _, err := stale.Replace(Files{"a.yaml": []byte("schemaVersion: 3\n")}); err == nil {
		t.Fatal("an edit overwrote the restored state")
	}
}

func TestOneFileEditKeepsTheDirectory(t *testing.T) {
	current := split(t, Files{"a.yaml": []byte("schemaVersion: 3\n"), "b.yaml": []byte("schemaVersion: 3\n")})
	edited, err := current.Replace(Files{"a.yaml": []byte("schemaVersion: 3\n# edit\n"), "b.yaml": current.Files["b.yaml"]})
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(current.info, edited.info) {
		t.Error("a one-file edit replaced the directory")
	}
	// Two files change in one step, and an interrupted older run is cleaned up.
	leftover := filepath.Join(filepath.Dir(current.path), ".services.next-old")
	if err := os.Mkdir(leftover, 0o700); err != nil {
		t.Fatal(err)
	}
	swapped, err := edited.Replace(Files{"c.yaml": []byte("schemaVersion: 3\n")})
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(edited.info, swapped.info) || len(swapped.Files) != 1 {
		t.Error("a change of several files was not one swap")
	}
	if _, err := os.Lstat(leftover); !os.IsNotExist(err) {
		t.Errorf("leftover staging: %v", err)
	}
}

func TestReplaceKeepsOtherFilesAndSkipsEqualContent(t *testing.T) {
	current := split(t, Files{"a.yaml": []byte("schemaVersion: 3\n"), "b.yaml": []byte("schemaVersion: 3\n")})
	same, err := current.Replace(current.Files)
	if err != nil || !os.SameFile(current.info, same.info) {
		t.Fatalf("equal content was published again: %v", err)
	}
	note := filepath.Join(current.path, "README")
	if err := os.WriteFile(note, []byte("operator note"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := same.Replace(Files{"c.yaml": []byte("schemaVersion: 3\n")}); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(note); err != nil || string(data) != "operator note" {
		t.Errorf("the note was lost: %v", err)
	}
}

func TestSingleFileRevisionIsItsDigest(t *testing.T) {
	if got := single(t, "").Revision(); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal(got)
	}
}

func TestEditKeepsCommentsOfUnchangedValues(t *testing.T) {
	wanted, err := appspec.Parse([]byte(monolith))
	if err != nil {
		t.Fatal(err)
	}
	services := wanted["services"].(map[string]any)
	photos := services["photos"].(map[string]any)
	photos["name"] = "Family photos"
	photos["storage"] = photos["storage"].([]any)[:1]
	photos["description"] = "New"
	delete(services, "music")
	edited, ok := Edit([]byte(monolith), wanted)
	if !ok {
		t.Fatal("not expressed")
	}
	for _, text := range []string{"# header", "# photos for the family", "name: Family photos", "description: New",
		"- {credential: photos-key, use: file}"} {
		if !strings.Contains(string(edited), text) {
			t.Errorf("lost %q in\n%s", text, edited)
		}
	}
	if strings.Contains(string(edited), "music") {
		t.Errorf("kept a removed service:\n%s", edited)
	}
}

func TestEditRefusesAChangeThroughASharedAnchor(t *testing.T) {
	raw := []byte("schemaVersion: 3\nservices:\n  a: &shared {name: A}\n  b: *shared\n")
	wanted, err := appspec.Parse(raw)
	if err != nil {
		t.Skip("anchors are refused by the parser")
	}
	wanted["services"].(map[string]any)["a"] = map[string]any{"name": "Changed"}
	if edited, ok := Edit(raw, wanted); ok {
		t.Fatalf("accepted\n%s", edited)
	}
}
