package control

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/appbackup"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

// The fake systemctl is this program, because an apply compiles the state.
func TestMain(m *testing.M) {
	if root := os.Getenv("NAS_FAKE_SYSTEMCTL"); root != "" {
		if err := fakeSystemctl(root, os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

const (
	oldDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	newDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	theApp    = "nas-v2-app.service"

	installedApps = "/var/lib/nas-control/apps"
)

func fakeSystemctl(root string, args []string) error {
	at := func(name string) string { return filepath.Join(root, name) }
	unit := func(name string) string { return at("units/" + name) }
	operands := args[slices.Index(args, "--")+1:]
	switch args[0] {
	case "show":
		for _, name := range operands {
			state := "inactive"
			if _, err := os.Stat(unit(name)); err == nil {
				state = "active"
			}
			starts, _ := os.ReadFile(at("starts"))
			fmt.Printf("Id=%s\nLoadState=loaded\nActiveState=%s\nSubState=x\nActiveEnterTimestampMonotonic=%d\n\n", name, state, len(starts))
		}
		return nil
	case "stop":
		for _, name := range operands {
			if err := os.Remove(unit(name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	if !slices.Equal(operands, []string{"reconcile.service"}) {
		for _, name := range operands {
			if err := os.WriteFile(unit(name), nil, 0o600); err != nil {
				return err
			}
		}
		return nil
	}
	document, revision, err := compiler.ReadDocument(at("services.yaml"))
	if err != nil {
		return err
	}
	effective, err := compiler.Compile(document, compiler.Options{Spec: at("services.yaml"), Schema: os.Getenv("NAS_FAKE_SCHEMA")}, false)
	if err != nil {
		return err
	}
	service := effective["services"].(map[string]any)["app"].(map[string]any)
	place := effective["storageResources"].(map[string]any)["data"].(map[string]any)["path"].(string)
	runtime := service["runtime"].(map[string]any)
	image, single := runtime["image"].(string)
	if !single {
		image = fmt.Sprint(runtime["images"])
	}
	held, _ := filepath.Glob(at("held/*"))
	log, err := os.OpenFile(at("log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	fmt.Fprintf(log, "%s held=%d\n", image, len(held))
	if _, err := os.Stat(at("broken")); err == nil && strings.Contains(image, newDigest) {
		// The new version converts its data before it fails. The apply then brings
		// the last desired state back and leaves the application stopped.
		before, err := os.ReadFile(at("applied/services.yaml"))
		return errors.Join(err, os.WriteFile(filepath.Join(place, "record"), []byte("converted"), 0o600),
			os.WriteFile(at("services.yaml"), before, 0o600), errors.New("not ready"))
	}
	spec, err := os.ReadFile(at("services.yaml"))
	if err != nil {
		return err
	}
	effective["provenance"] = map[string]any{"desiredSha256": revision}
	raw, err := json.Marshal(effective)
	// The compiler admits only sources below the installed application root.
	applied := bytes.ReplaceAll(raw, []byte(installedApps), []byte(at("apps")))
	return errors.Join(err, os.WriteFile(at("effective.json"), raw, 0o600), os.WriteFile(at("applied/effective.json"), applied, 0o600),
		os.WriteFile(at("applied/services.yaml"), spec, 0o600), os.WriteFile(unit(theApp), nil, 0o600))
}

type updateFixture struct{ restoreFixture }

func newUpdateFixture(t *testing.T, image string) updateFixture {
	t.Helper()
	fixture := updateFixture{newRestoreFixture(t)}
	t.Setenv("NAS_FAKE_SYSTEMCTL", fixture.root)
	t.Setenv("NAS_FAKE_SCHEMA", fixture.control.Options.Schema)
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"units", "held", "applied"} {
		if err := os.MkdirAll(fixture.path(name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fixture.write("services.yaml", `schemaVersion: 3
storageResources:
  data: {path: `+fixture.path("data")+`, stateClass: authoritative, capabilities: [read, write]}
  photos: {path: `+fixture.path("photos")+`, stateClass: authoritative, capabilities: [read, write], onUpdate: share}
services:
  app:
    name: App
    workload: {kind: daemon}
    # The version of the application.
    runtime: {type: oci, image: "`+image+`"}
    updates: {automatic: true}
    readiness: {probes: [{type: tcp, port: 8080}]}
    storage:
      - {resource: data, mountPath: /data, access: write}
      - {resource: photos, mountPath: /photos, access: write}
`)
	fixture.write("tags", `"1.0.0","1.1.0","1.2.0-rc1","2.0.0","latest"`)
	fixture.write("podman", `#!/bin/sh
echo "$@" >> `+fixture.path("pulled")+`
[ "$1" != image ] || echo '["registry.example/app@`+oldDigest+`","registry.example/worker@`+oldDigest+`"]'
`)
	fixture.write("skopeo", `#!/bin/sh
case "$1 $3$2" in
list-tags*) echo '{"Tags":['"$(cat `+fixture.path("tags")+`)"']}';;
*:1.0.0*) echo '{"Digest":"`+oldDigest+`"}';;
*) echo '{"Digest":"`+newDigest+`","Labels":{"org.opencontainers.image.source":"https://example.com/app"}}';;
esac
`)
	fixture.control.Systemctl, fixture.control.unit = program, "reconcile.service"
	fixture.control.Effective, fixture.control.Reconciled = fixture.path("effective.json"), fixture.path("reconciled.json")
	fixture.control.skopeo, fixture.control.held = fixture.path("skopeo"), fixture.path("held")
	fixture.control.restore.Updates = fixture.path("updates")
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	locks := oplock.OperationRoot
	oplock.OperationRoot = fixture.path("locks")
	t.Cleanup(func() { oplock.OperationRoot = locks })
	fixture.reconcile()
	return fixture
}

func (fixture updateFixture) reconcile() {
	fixture.t.Helper()
	if output, err := exec.Command(fixture.control.Systemctl, "start", "--", "reconcile.service").CombinedOutput(); err != nil { // #nosec G204 -- this test program
		fixture.t.Fatalf("%v: %s", err, output)
	}
}

func (fixture updateFixture) desired() string {
	fixture.t.Helper()
	raw, err := os.ReadFile(fixture.path("services.yaml"))
	if err != nil {
		fixture.t.Fatal(err)
	}
	return string(raw)
}

func (fixture updateFixture) running() bool {
	_, err := os.Stat(fixture.path("units/" + theApp))
	return err == nil
}

func TestAnUpdateRunsOnACopyAndHoldsTheUsers(t *testing.T) {
	fixture := newUpdateFixture(t, "registry.example/app:1.0.0")
	result, err := fixture.control.updateApplication(t.Context(), "app", false)
	if err != nil || result["updated"] != true {
		t.Fatalf("%v, %v", result, err)
	}
	log, err := os.ReadFile(fixture.path("log"))
	want := "registry.example/app:1.0.0 held=0\nregistry.example/app:1.0.0@" + oldDigest + " held=0\nregistry.example/app:1.1.0@" + newDigest + " held=1\n"
	if err != nil || string(log) != want {
		t.Fatalf("applies:\n%s%v", log, err)
	}
	copies := fixture.copies()
	if len(copies) != 1 || storageOf(fixture.restoreFixture) != copies[0] || fixture.used() != "present" || !fixture.running() {
		t.Fatalf("copies %q, desired:\n%s", copies, fixture.desired())
	}
	if !strings.Contains(fixture.desired(), "# The version of the application.") || !strings.Contains(fixture.desired(), "path: "+fixture.path("photos")+",") {
		t.Fatalf("desired:\n%s", fixture.desired())
	}
	if held, _ := filepath.Glob(fixture.path("held/*")); len(held) != 0 {
		t.Fatalf("the application stays closed: %q", held)
	}
	result, err = fixture.control.updateApplication(t.Context(), "app", false)
	if err != nil || result["updated"] != false {
		t.Fatalf("%v, %v", result, err)
	}

	// A later update removes the copy that only the version before the last one
	// used, and never the place that the administrator chose.
	for _, next := range []string{"3", "4"} {
		first := storageOf(fixture.restoreFixture)
		fixture.write("skopeo", `#!/bin/sh
[ "$1" != list-tags ] || { echo '{"Tags":["1.`+next+`.0"]}'; exit; }
echo '{"Digest":"sha256:`+strings.Repeat(next, 64)+`"}'
`)
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second))) // the names count seconds
		if _, err := fixture.control.updateApplication(t.Context(), "app", false); err != nil {
			t.Fatal(err)
		}
		left := fixture.copies()
		if len(left) != 2 || left[0] != first || left[1] != storageOf(fixture.restoreFixture) {
			t.Fatalf("left: %q", left)
		}
	}
	if _, err := os.Stat(fixture.path("data/record")); err != nil {
		t.Fatal("the original data is gone")
	}
}

func TestAFailedUpdateReturnsTheVersionWithItsData(t *testing.T) {
	if testing.Short() {
		t.Skip("the build sandbox of Nix refuses the setgid bit of the lock directory")
	}
	image := "registry.example/app:1.0.0@" + oldDigest
	fixture := newUpdateFixture(t, image)
	before := fixture.desired()
	fixture.write("broken", "")
	unchanged := func() {
		t.Helper()
		if fixture.desired() != before || fixture.used() != "present" || len(fixture.copies()) != 0 || !fixture.running() {
			t.Fatalf("running %v, data %q, copies %q, desired:\n%s", fixture.running(), fixture.used(), fixture.copies(), fixture.desired())
		}
	}
	// The daily run reports the failure once and does not try the same images again.
	_, err := fixture.control.checkUpdates(t.Context(), true)
	fixture.expect(err, "the previous version returns with its data")
	unchanged()
	result, err := fixture.control.checkUpdates(t.Context(), true)
	if err != nil || !result["available"].(availability).Applications["app"].Failed {
		t.Fatalf("%v, %v", result, err)
	}
	status, err := fixture.control.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	offer, _ := status["services"].([]editor.Object)[0]["update"].(applicationOffer)
	if len(offer.Images) != 1 || offer.Images[0].Major != "2.0.0" || offer.Images[0].Next != "registry.example/app:1.1.0@"+newDigest ||
		offer.Images[0].Source != "https://example.com/app" {
		t.Fatalf("offer %+v", offer)
	}

	// A copy that fails changes nothing.
	fixture.write("cp", "#!/bin/sh\necho full >&2\nexit 1\n")
	fixture.control.restore.Copy = fixture.path("cp")
	_, err = fixture.control.updateApplication(t.Context(), "app", false)
	fixture.expect(err, "full")
	unchanged()
	// Neither does an application that somebody starts during the copy.
	fixture.write("cp", "#!/bin/sh\necho again >> "+fixture.path("starts")+"\n")
	_, err = fixture.control.updateApplication(t.Context(), "app", false)
	fixture.expect(err, "was started during the copy")
	unchanged()
}

func TestAnUpdateIsRefusedWhenItCannotReturn(t *testing.T) {
	fixture := newUpdateFixture(t, "registry.example/app:1.0.0")
	good := fixture.desired()
	for _, change := range []struct{ from, to, want string }{
		{"    readiness: {probes: [{type: tcp, port: 8080}]}\n", "", "must always run and have a readiness check"},
		{"stateClass: authoritative, capabilities: [read, write]}\n", "stateClass: authoritative, scope: user, pathTemplate: \"" + fixture.path("data") + "/{user}\", capabilities: [read, write]}\n", "one directory per user"},
		{"services:\n", "services:\n  other: {name: Other, workload: {kind: job}, runtime: {type: oci, image: \"registry.example/other:1\"}, storage: [{resource: data, mountPath: /data, access: write}]}\n", "another application writes"},
	} {
		fixture.write("services.yaml", strings.Replace(good, change.from, change.to, 1))
		fixture.reconcile()
		_, err := fixture.control.updateApplication(t.Context(), "app", false)
		fixture.expect(err, change.want)
	}
	fixture.write("services.yaml", good+"# not applied\n")
	_, err := fixture.control.updateApplication(t.Context(), "app", false)
	fixture.expect(err, "not applied yet")
	if len(fixture.copies()) != 0 {
		t.Fatal("a refused update copied data")
	}
}

// Every container of a Compose application is updated together. The file keeps
// what the administrator wrote, and the desired state names the new images.
func TestAComposeApplicationIsUpdatedAsOne(t *testing.T) {
	fixture := newUpdateFixture(t, "registry.example/app:1.0.0")
	fixture.control.appRoot = fixture.path("apps")
	source := fixture.path("apps/app/compose.yaml")
	if err := os.MkdirAll(filepath.Dir(source), 0o700); err != nil {
		t.Fatal(err)
	}
	const file = `services:
  web: {image: "registry.example/app:1.0.0"}
  worker: {image: "registry.example/worker:1.0.0"}
`
	fixture.write("apps/app/compose.yaml", file)
	desired := strings.NewReplacer(`{type: oci, image: "registry.example/app:1.0.0"}`, "{type: compose, source: "+installedApps+"/app/compose.yaml}",
		"mountPath: ", "target: web, mountPath: ").Replace(fixture.desired())
	fixture.write("services.yaml", desired)
	fixture.reconcile()

	answer, err := fixture.control.checkUpdates(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	offer := answer["available"].(availability).Applications["app"]
	if offer.Error != "" || offer.Refused != "" || len(offer.Images) != 2 || offer.Images[1].Next != "registry.example/worker:1.1.0@"+newDigest {
		t.Fatalf("offer %+v", offer)
	}
	if result, err := fixture.control.updateApplication(t.Context(), "app", false); err != nil || result["updated"] != true {
		t.Fatalf("%v, %v", result, err)
	}
	log, err := os.ReadFile(fixture.path("log"))
	want := "map[web:registry.example/app:1.1.0@" + newDigest + " worker:registry.example/worker:1.1.0@" + newDigest + "] held=1\n"
	if err != nil || !strings.HasSuffix(string(log), want) || len(fixture.copies()) != 1 {
		t.Fatalf("applies:\n%s%v", log, err)
	}
	if raw, err := os.ReadFile(source); err != nil || string(raw) != file { // #nosec G304 -- a file of this test
		t.Fatalf("the Compose file changed:\n%s%v", raw, err)
	}

	// Nothing could bring the contents of a named volume back.
	fixture.write("apps/app/compose.yaml", strings.Replace(file, `worker:1.0.0"}`, `worker:1.0.0", volumes: ["cache:/cache"]}`, 1)+"volumes: {cache: {}}\n")
	_, err = fixture.control.updateApplication(t.Context(), "app", false)
	fixture.expect(err, "named volume")
}

func TestImageReferences(t *testing.T) {
	for image, want := range map[string]reference{
		"docker.io/library/redis":               {"docker.io/library/redis", "latest", ""},
		"localhost:5000/app:1":                  {"localhost:5000/app", "1", ""},
		"ghcr.io/a/b:v1.2-x@sha256:0123456789a": {"ghcr.io/a/b", "v1.2-x", "sha256:0123456789a"},
	} {
		if got, err := parseReference(image); err != nil || got != want {
			t.Errorf("%s: %+v, %v", image, got, err)
		}
	}
	for _, image := range []string{"redis:7", "library/redis:7", "ghcr.io/a/b@sha256:01"} {
		if got, err := parseReference(image); err == nil {
			t.Errorf("%s: %+v", image, got)
		}
	}
	tags := []string{"0.9.0", "0.9.4", "0.10.0", "1.0.0", "0.9.9-rc1", "nightly"}
	for from, want := range map[string][2]string{"0.9.1": {"0.9.4", "1.0.0"}, "nightly": {"nightly", "nightly"}, "1.0.0": {"1.0.0", "1.0.0"}} {
		if got := [2]string{newest(reference{tag: from}, tags, false), newest(reference{tag: from}, tags, true)}; got != want {
			t.Errorf("%s: %v", from, got)
		}
	}
}

// A dataset is cloned, so the copy needs no time and no space.
func TestDatasetsAreCloned(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "data")
	log := filepath.Join(root, "log")
	script := `#!/bin/sh
echo "$@" >> ` + log + `
case "$*" in
"get -H -o value mountpoint"*) echo ` + path + `;;
"get -H -o value origin"*) echo "tank/data@old";;
"list -H tank/data.copy-"*) [ -e ` + root + `/cloned ] || { echo "dataset does not exist" >&2; exit 1; };;
"list -H -o name -t filesystem,volume -r tank/data") echo tank/data;;
clone*) touch ` + root + `/cloned;;
esac
`
	zfs := filepath.Join(root, "zfs")
	if err := errors.Join(os.Mkdir(path, 0o700), os.WriteFile(zfs, []byte(script), 0o700)); err != nil {
		t.Fatal(err)
	}
	restore := appbackup.Restore{StorageTools: root, Updates: root}
	previous := appbackup.Place{Path: path, Dataset: "tank/data"}
	control := Control{restore: restore}
	moves, err := control.restore.PlanMoves(t.Context(), map[string]appbackup.Place{"data": previous}, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if err := restore.CopyMoves(t.Context(), moves); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log)
	want := "snapshot tank/data@copy-20260102T030405Z\nclone -o mountpoint=" + path + ".copy-20260102T030405Z tank/data@copy-20260102T030405Z tank/data.copy-20260102T030405Z\n"
	if err != nil || !strings.HasSuffix(string(raw), want) {
		t.Fatalf("%s%v", raw, err)
	}
	// After the version is proven, the older of two copies goes. Its clone takes
	// the snapshots over first.
	first := appbackup.Place{Path: path + ".copy-20250102T030405Z", Dataset: "tank/data.copy-20250102T030405Z"}
	second := moves[0].Copy
	if err := restore.PersistUpdate(appbackup.UpdateRecord{Application: "app", Proven: true,
		Moves: []appbackup.Move{{Resource: "data", Previous: first, Copy: second}}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zfs, []byte(strings.Replace(script, "tank/data@old", first.Dataset+"@copy", 1)), 0o700); err != nil { // #nosec G306 -- a script
		t.Fatal(err)
	}
	uses := func(string) string { return second.Path }
	if _, err := restore.SettleUpdate(t.Context(), "app", uses, uses); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(log)
	order := []string{"promote " + second.Dataset, "destroy -r " + first.Dataset, "destroy " + second.Dataset + "@copy-20260102T030405Z"}
	lines := slices.DeleteFunc(strings.Split(string(raw), "\n"), func(line string) bool { return !slices.Contains(order, line) })
	if err != nil || !slices.Equal(lines, order) {
		t.Fatalf("%s%v", raw, err)
	}
}
