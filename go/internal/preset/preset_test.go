package preset

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

const small = `format: 1
id: notes
name: Notes
description: Text
files:
  service.yaml: |
    services: {notes: {runtime: {image: example.org/a:1}}}
`

func TestParseRefusesWhatItDoesNotKnow(t *testing.T) {
	preset, err := Parse([]byte(small))
	if err != nil || preset.ID != "notes" || len(preset.images()) != 1 {
		t.Fatalf("%+v, %v", preset, err)
	}
	for name, text := range map[string]string{
		"format":         strings.Replace(small, "format: 1", "format: 2", 1),
		"id":             strings.Replace(small, "id: notes", "id: ../notes", 1),
		"no name":        strings.Replace(small, "name: Notes\n", "", 1),
		"no service":     strings.Replace(small, "service.yaml", "compose.yaml", 1),
		"field":          small + "script: rm\n",
		"documents":      small + "---\na: 1\n",
		"file":           small + "  secret: a\n",
		"path":           small + "  files/config/../../a: a\n",
		"absolute":       small + "  files/config//a: a\n",
		"resource alone": small + "  files/config: a\n",
		"no preset":      "a",
		"size":           small + "# " + strings.Repeat("a", maxSize),
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRenderChangesWholeNamesOnly(t *testing.T) {
	text := "https://notes.local/a http://notes.local my-notes.local notes.localhost /tank/x tank/nas/x /tanker"
	for host, want := range map[string]string{
		"nas.local:8443":  "https://notes.local:8443/a http://notes.local my-notes.local notes.localhost /pool/x pool/box/x /tanker",
		"nas.example.org": "https://notes.nas.example.org/a http://notes.nas.example.org my-notes.local notes.localhost /pool/x pool/box/x /tanker",
	} {
		if got := (Installer{Root: "/pool", Dataset: "pool/box", PublicHost: host}).render("notes", text); got != want {
			t.Errorf("%s: %s", host, got)
		}
	}
}

func catalogue(t *testing.T, pages map[string]string) Catalogue {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text, found := pages[r.URL.Path]
		switch {
		case !found:
			http.NotFound(w, r)
		case strings.HasPrefix(text, "http:"):
			http.Redirect(w, r, text, http.StatusFound)
		default:
			_, _ = w.Write([]byte(text))
		}
	}))
	t.Cleanup(server.Close)
	c := NewCatalogue(server.URL + "/")
	c.client.Transport = server.Client().Transport
	return c
}

func index(t *testing.T, format int, entries ...Entry) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"format": format, "presets": entries})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestCatalogue(t *testing.T) {
	entry := Entry{ID: "notes", Name: "Notes", SHA256: digest([]byte(small))}
	pages := map[string]string{
		"/index.json":         index(t, 1, entry, Entry{ID: "old", SHA256: "0"}, Entry{ID: "wrong", SHA256: digest([]byte(small))}),
		"/presets/notes.yaml": small, "/presets/old.yaml": small, "/presets/wrong.yaml": small,
		"/away": "http://example.org/", "/large": strings.Repeat("a", maxSize+1),
	}
	c := catalogue(t, pages)
	for _, source := range []string{"notes", c.Address + "/presets/notes.yaml"} {
		if preset, err := c.Fetch(t.Context(), source); err != nil || preset.Digest() != entry.SHA256 {
			t.Errorf("%s: %+v, %v", source, preset, err)
		}
	}
	for source, reason := range map[string]string{
		"old": "does not match", "wrong": "another preset", "missing": "no preset",
		"http://example.org/a.yaml": "https://", "https://me:pass@example.org/a": "password", "../a": "https://",
		c.Address + "/away": "away from https", c.Address + "/large": "larger", c.Address + "/none": "404",
	} {
		if _, err := c.Fetch(t.Context(), source); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%s: %v", source, err)
		}
	}
	for _, page := range []string{index(t, 2, entry), index(t, 1, Entry{ID: "../a"}), "no"} {
		pages["/index.json"] = page
		if _, err := c.List(t.Context()); err == nil {
			t.Errorf("the list %s was accepted", page)
		}
	}
	if entries, err := NewCatalogue("").List(t.Context()); err != nil || len(entries) != 0 {
		t.Error(entries, err)
	}
}

func TestDifferenceHidesTheSecret(t *testing.T) {
	newest := small + "  compose.yaml: |\n    password: \"@SECRET@\"\n    restart: always\n"
	c := catalogue(t, map[string]string{"/index.json": index(t, 1, Entry{ID: "notes", SHA256: digest([]byte(newest))}), "/presets/notes.yaml": newest})
	apps := t.TempDir()
	directory := filepath.Join(apps, "notes")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("secret", "hush")
	write("compose.yaml", "password: \"hush\"\nrestart: no\n")
	installer := Installer{Catalogue: c, Root: "/tank", Dataset: "tank/nas", PublicHost: "nas.local", Apps: apps,
		Run: func(input string, argv ...string) (nascommon.CommandResult, error) {
			if argv[0] == control {
				return nascommon.CommandResult{Stdout: `{"split":true,"files":[{"application":"notes","yaml":"services: {notes: {runtime: {image: example.org/a:1}}}\n"}]}`}, nil
			}
			return nascommon.RunCommand(argv, nascommon.RunOptions{})
		}}
	got, err := installer.Difference(t.Context(), "notes")
	if err != nil || strings.Contains(got, "hush") || !strings.Contains(got, "-restart: no\n+restart: always") || strings.Contains(got, "preset service.yaml") {
		t.Errorf("%s, %v", got, err)
	}
	write("preset.json", `{"source":""}`)
	if _, err := installer.Difference(t.Context(), "notes"); err == nil {
		t.Error("a preset without a source was compared")
	}
	if _, err := installer.Difference(t.Context(), "other"); err == nil {
		t.Error("an application that is not installed was compared")
	}
}

func TestBusyCatalogueIsAskedAgain(t *testing.T) {
	for _, test := range []struct{ status, failures, requests int }{
		{http.StatusServiceUnavailable, 2, 3},
		{http.StatusTooManyRequests, attempts, attempts},
		{http.StatusNotFound, 1, 1},
	} {
		requests := 0
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if requests++; requests <= test.failures {
				w.WriteHeader(test.status)
				return
			}
			_, _ = w.Write([]byte(small))
		}))
		c := NewCatalogue(server.URL)
		c.client.Transport, c.pause = server.Client().Transport, time.Millisecond
		_, err := c.Fetch(t.Context(), server.URL+"/notes.yaml")
		server.Close()
		if requests != test.requests || (err == nil) != (test.requests > test.failures) {
			t.Errorf("%d: %d requests, %v", test.status, requests, err)
		}
	}
}

func TestCreateDatasetUsesBtrfsSubvolumes(t *testing.T) {
	t.Setenv("NAS_STORAGE_BACKEND", "btrfs")
	rootDir := t.TempDir()
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var cmds []string
	inst := Installer{
		Root:    rootDir,
		Dataset: "tank/nas",
		Run: func(_ string, argv ...string) (nascommon.CommandResult, error) {
			cmds = append(cmds, strings.Join(argv, " "))
			if len(argv) == 4 && argv[0] == "btrfs" && argv[1] == "subvolume" && argv[2] == "create" {
				return nascommon.CommandResult{}, os.MkdirAll(argv[3], 0o755)
			}
			return nascommon.CommandResult{}, nil
		},
	}
	if err := inst.createDataset(root, "apps/notes"); err != nil {
		t.Fatalf("createDataset btrfs: %v", err)
	}
	want := []string{
		"btrfs subvolume create " + filepath.Join(rootDir, "apps"),
		"btrfs subvolume create " + filepath.Join(rootDir, "apps/notes"),
	}
	if strings.Join(cmds, "\n") != strings.Join(want, "\n") {
		t.Fatalf("cmds = %q, want %q", cmds, want)
	}
	// A plain directory becomes a subvolume only while it is empty.
	cmds = nil
	if err := inst.createDataset(root, "apps/notes"); err != nil || len(cmds) != 1 || cmds[0] != want[1] {
		t.Fatalf("an empty directory: %q, %v", cmds, err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "apps/notes/note"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cmds = nil
	if err := inst.createDataset(root, "apps/notes"); err == nil || len(cmds) != 0 {
		t.Fatalf("a directory with files: %q, %v", cmds, err)
	}
	// It may hold a new subvolume.
	if err := inst.createDataset(root, "apps/notes/db"); err != nil || len(cmds) != 1 {
		t.Fatalf("below a directory with files: %q, %v", cmds, err)
	}
}

func TestMalformedPresetDoesNotEchoItsContents(t *testing.T) {
	const private = "private-first-line"
	_, err := Parse([]byte(private + "\n"))
	if err == nil || strings.Contains(err.Error(), private) {
		t.Fatalf("got %v", err)
	}
}
