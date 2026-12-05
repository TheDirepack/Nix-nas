package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
)

const deviceCarol = "QQQQQQQ-RRRRRRR-SSSSSSS-TTTTTTT-UUUUUUU-VVVVVVV-WWWWWWW-XXXXXXX"

func testFolder(name string, devices ...string) SyncthingFolder {
	refs := []FolderDevice{}
	for _, d := range devices {
		refs = append(refs, FolderDevice{DeviceID: devID(d)})
	}
	return SyncthingFolder{ID: FolderIDFor(uname(name)), Label: name + " Backup", Path: "/shares/users/" + name + "/syncthing",
		Type: "receiveonly", Devices: refs, IgnorePerms: true, FSWatcherEnabled: true, RescanIntervalS: 3600,
		PullerMaxPendingKiB: 16384, ScanProgressIntervalS: -1,
		Versioning: Versioning{Type: "staggered", Params: map[string]string{"cleanInterval": "3600", "maxAge": "31536000"}}}
}

func testDevice(id, name string) SyncthingDevice {
	return SyncthingDevice{DeviceID: devID(id), Name: name, Addresses: []string{"dynamic"}, NumConnections: 1}
}

func desiredOf(folders []SyncthingFolder, devices []SyncthingDevice) DesiredSet {
	desired := newDesiredSet()
	for _, f := range folders {
		desired.Folders[f.ID] = f
	}
	for _, d := range devices {
		desired.Devices[d.DeviceID] = d
	}
	return desired
}

func observedFrom(t testing.TB, folder SyncthingFolder) ObservedFolder {
	var observed ObservedFolder
	noError(t, json.Unmarshal([]byte(asJSON(t, folder)), &observed))
	return observed
}

func observedDevice(t testing.TB, device SyncthingDevice) ObservedDevice {
	var observed ObservedDevice
	noError(t, json.Unmarshal([]byte(asJSON(t, device)), &observed))
	return observed
}

// fakeST is an in-memory Syncthing.
type fakeST struct {
	t         *testing.T
	folders   map[string]ObservedFolder
	devices   map[DeviceID]ObservedDevice
	restart   bool
	calls     []string
	deleteErr map[string]error
	failPut   error
}

func newFakeST(t *testing.T) *fakeST {
	return &fakeST{t: t, folders: map[string]ObservedFolder{}, devices: map[DeviceID]ObservedDevice{}, deleteErr: map[string]error{}}
}

func (s *fakeST) Folders() ([]ObservedFolder, error) {
	s.calls = append(s.calls, "GET folders")
	out := []ObservedFolder{}
	for _, f := range s.folders {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *fakeST) Devices() ([]ObservedDevice, error) {
	s.calls = append(s.calls, "GET devices")
	out := []ObservedDevice{}
	for _, d := range s.devices {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID.s < out[j].DeviceID.s })
	return out, nil
}

func (s *fakeST) PutDevice(d SyncthingDevice) error {
	if s.failPut != nil {
		return s.failPut
	}
	s.calls = append(s.calls, "PUT device "+d.DeviceID.String())
	s.devices[d.DeviceID] = observedDevice(s.t, d)
	return nil
}

func (s *fakeST) PutFolder(f SyncthingFolder) error {
	if s.failPut != nil {
		return s.failPut
	}
	s.calls = append(s.calls, "PUT folder "+f.ID.String())
	s.folders[f.ID.String()] = observedFrom(s.t, f)
	return nil
}

func (s *fakeST) DeleteFolder(id string) error {
	s.calls = append(s.calls, "DELETE folder "+id)
	if err := s.deleteErr["folder:"+id]; err != nil {
		if HTTPStatus(err) == 404 {
			delete(s.folders, id)
		}
		return err
	}
	delete(s.folders, id)
	return nil
}

func (s *fakeST) DeleteDevice(id DeviceID) error {
	s.calls = append(s.calls, "DELETE device "+id.String())
	if err := s.deleteErr["device:"+id.String()]; err != nil {
		return err
	}
	delete(s.devices, id)
	return nil
}

func (s *fakeST) RestartRequired() (bool, error) { return s.restart, nil }

func (s *fakeST) Restart() error { s.calls = append(s.calls, "POST restart"); return nil }

func (s *fakeST) mutations() []string {
	var out []string
	for _, c := range s.calls {
		if !strings.HasPrefix(c, "GET") {
			out = append(out, c)
		}
	}
	return out
}

type stFixture struct {
	t   *testing.T
	api *fakeST
	cfg Config
	r   *SyncthingReconciler
	err *strings.Builder
}

func newST(t *testing.T) *stFixture {
	noSleep(t)
	dir := t.TempDir()
	stderr := &strings.Builder{}
	cfg := Config{SyncthingEnabled: true, SyncthingURL: must(NewBaseURL("http://pinned.invalid:8384")),
		StatePath: abs(t, filepath.Join(dir, "state.json")), SyncthingJournalPath: abs(t, filepath.Join(dir, "journal.json")),
		ShareRoot: abs(t, dir), Stderr: stderr}
	api := newFakeST(t)
	return &stFixture{t: t, api: api, cfg: cfg, err: stderr,
		r: &SyncthingReconciler{Cfg: cfg, API: api, EnsureFolder: func(string) error { return nil }}}
}

func (f *stFixture) writeState(state ownership) {
	noError(f.t, opjournal.AtomicWriteJSON(f.cfg.StatePath.String(), state, 0o600))
}

func (f *stFixture) readState() ownership {
	state, err := loadOwnership(f.cfg)
	noError(f.t, err)
	return state
}

func (f *stFixture) journalExists() bool {
	_, err := os.Stat(f.cfg.SyncthingJournalPath.String())
	return err == nil
}

func ownedBy(generation string, folders []string, devices []string) ownership {
	state := ownership{SchemaVersion: ownershipVersion, Generation: generation, Folders: []FolderID{}, Devices: []DeviceID{}}
	for _, id := range folders {
		state.Folders = append(state.Folders, must(NewFolderID(id)))
	}
	for _, id := range devices {
		state.Devices = append(state.Devices, devID(id))
	}
	return state
}

func TestUnresolvedSyncthingEndpointFailsBeforeReadingTheAPIKey(t *testing.T) {
	read := false
	client := &SyncthingClient{baseError: "effective state is malformed", http: newHTTPDoer(),
		readFile: func(string) (string, bool, error) { read = true; return "key", true, nil }}
	_, err := client.Folders()
	wantError(t, err, "endpoint is unavailable: effective state is malformed")
	if read {
		t.Fatal("the API key was read for an unresolved endpoint")
	}
}

func TestSyncthingClientSendsTheKeyOnlyToThePinnedEndpointAndDecodesStrictly(t *testing.T) {
	var seenURL, seenKey string
	body := `[{"id": "f", "devices": [{"deviceID": "` + deviceAlice + `", "introducedBy": ""}], "extra": true}]`
	client := &SyncthingClient{base: must(NewBaseURL("http://pinned.invalid:8384")),
		http: doerWith(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			seenURL, seenKey = r.URL.String(), r.Header.Get("X-API-Key")
			return reply(200, body), nil
		})),
		readFile: func(string) (string, bool, error) { return "dedicated\n", true, nil }}
	folders, err := client.Folders()
	noError(t, err)
	if seenURL != "http://pinned.invalid:8384/rest/config/folders" || seenKey != "dedicated" || folders[0].ID != "f" {
		t.Fatalf("url=%q key=%q folders=%+v", seenURL, seenKey, folders)
	}
	client.http = doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) { return reply(200, `{}`), nil }))
	_, err = client.Folders()
	wantError(t, err, "did not return a valid list")
	client.http = doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return reply(200, `[{"deviceID": "not-a-device"}]`), nil
	}))
	if _, err = client.Devices(); err == nil {
		t.Fatal("a device with an invalid ID was accepted")
	}
	client.http = doerWith(roundTripFunc(func(*http.Request) (*http.Response, error) { return reply(200, `{"requiresRestart": 1}`), nil }))
	if _, err = client.RestartRequired(); err == nil {
		t.Fatal("a numeric requiresRestart was accepted")
	}
}

func TestSyncthingAPIKeyPrefersDedicatedFileThenConfigXML(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{SyncthingConfigDir: abs(t, dir)}
	client := NewSyncthingClient(cfg)
	writeFile(t, filepath.Join(dir, "apikey"), "dedicated\n")
	if key := must(client.apiKey()); key.Reveal() != "dedicated" {
		t.Fatalf("key = %q", key.Reveal())
	}
	noError(t, os.Remove(filepath.Join(dir, "apikey")))
	writeFile(t, filepath.Join(dir, "config.xml"), "<configuration><apikey>xml-key</apikey></configuration>")
	if key := must(client.apiKey()); key.Reveal() != "xml-key" {
		t.Fatalf("key = %q", key.Reveal())
	}
	writeFile(t, filepath.Join(dir, "apikey"), " \n")
	if key := must(client.apiKey()); key.Reveal() != "xml-key" {
		t.Fatalf("a blank dedicated file must fall back, got %q", key.Reveal())
	}
	writeFile(t, filepath.Join(dir, "config.xml"), "<configuration></configuration>")
	_, err := client.apiKey()
	wantError(t, err, "does not contain an API key")
	writeFile(t, filepath.Join(dir, "config.xml"), "<apikey>two words</apikey>")
	if _, err = client.apiKey(); err == nil {
		t.Fatal("a key containing whitespace was accepted")
	}
	noError(t, os.Remove(filepath.Join(dir, "config.xml")))
	_, err = client.apiKey()
	wantError(t, err, "API key is unavailable")
}

func TestRootReadsSyncthingKeyFilesOnlyAsTheSyncthingAccount(t *testing.T) {
	cmd := SyncthingReadCommand(context.Background(), "/usr/bin/nas-identity-sync", "/var/lib/syncthing/apikey", 4321, 4322)
	credential := cmd.SysProcAttr.Credential
	if credential.Uid != 4321 || credential.Gid != 4322 || credential.Groups == nil || len(credential.Groups) != 0 {
		t.Fatalf("credential = %+v", credential)
	}
	if len(cmd.Env) != 0 || cmd.Env == nil || cmd.Dir != "/" {
		t.Fatalf("env=%v dir=%q", cmd.Env, cmd.Dir)
	}
	if !reflect.DeepEqual(cmd.Args, []string{"/usr/bin/nas-identity-sync", ReadFileSubcommand, "/var/lib/syncthing/apikey"}) {
		t.Fatalf("args = %v", cmd.Args)
	}
}

func TestReadFileChildReadsUnprivilegedAndReportsMissingFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the child refuses to run privileged")
	}
	path := filepath.Join(t.TempDir(), "apikey")
	writeFile(t, path, "key\n")
	var out strings.Builder
	if code := ReadFileChild(path, &out); code != 0 || out.String() != "key\n" {
		t.Fatalf("code=%d out=%q", code, out.String())
	}
	if code := ReadFileChild(path+".missing", &out); code != childNotFoundExit {
		t.Fatalf("missing code = %d", code)
	}
	if code := ReadFileChild(t.TempDir(), &out); code != 1 {
		t.Fatalf("directory code = %d", code)
	}
}

func TestOwnershipStateLoaderIsStrictAndFailClosed(t *testing.T) {
	cfg := Config{StatePath: abs(t, filepath.Join(t.TempDir(), "state.json"))}
	state, err := loadOwnership(cfg)
	noError(t, err)
	if !ownershipEqual(state, emptyOwnership()) {
		t.Fatalf("state = %+v", state)
	}
	for name, content := range map[string]string{
		"malformed":      `{`,
		"array":          `[]`,
		"legacy":         `{"folders": [], "devices": []}`,
		"wrong version":  `{"schemaVersion": 3, "generation": "", "folders": [], "devices": []}`,
		"float version":  `{"schemaVersion": 2.0, "generation": "", "folders": [], "devices": []}`,
		"unknown field":  `{"schemaVersion": 2, "generation": "", "folders": [], "devices": [], "x": 1}`,
		"missing lists":  `{"schemaVersion": 2, "generation": ""}`,
		"unsafe folder":  `{"schemaVersion": 2, "generation": "", "folders": ["manual"], "devices": []}`,
		"unsafe device":  `{"schemaVersion": 2, "generation": "", "folders": [], "devices": ["x"]}`,
		"non-string ids": `{"schemaVersion": 2, "generation": "", "folders": [1], "devices": []}`,
	} {
		writeFile(t, cfg.StatePath.String(), content)
		if _, err := loadOwnership(cfg); err == nil || !strings.Contains(err.Error(), "Invalid identity sync state") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	writeFile(t, cfg.StatePath.String(), `{"schemaVersion": 2, "generation": "g", "folders": ["nas-alice-backup"], "devices": ["`+deviceAlice+`"]}`)
	state, err = loadOwnership(cfg)
	noError(t, err)
	if len(state.Folders) != 1 || state.Devices[0] != devID(deviceAlice) {
		t.Fatalf("state = %+v", state)
	}
}

func TestSyncthingIndexesRejectDuplicatesAndMalformedRows(t *testing.T) {
	_, err := foldersByID([]ObservedFolder{{ID: "a"}, {ID: "a"}})
	wantError(t, err, "duplicate identifier")
	_, err = foldersByID([]ObservedFolder{{}})
	wantError(t, err, "invalid object")
	_, err = devicesByID([]ObservedDevice{{DeviceID: devID(deviceAlice)}, {DeviceID: devID(deviceAlice)}})
	wantError(t, err, "duplicate identifier")
	_, err = devicesByID([]ObservedDevice{{}})
	wantError(t, err, "invalid object")
}

func TestConvergenceComparesEveryManagedSetting(t *testing.T) {
	want := testFolder("alice", deviceAlice)
	good := observedFrom(t, want)
	good.Devices = append(good.Devices, FolderDevice{DeviceID: devID(deviceBob)})
	good.Versioning.Params["cleanoutDays"] = "0"
	if !folderConverged(good, want) {
		t.Fatal("extra devices and versioning parameters must be tolerated")
	}
	mutations := map[string]func(*ObservedFolder){
		"label": func(f *ObservedFolder) { f.Label = "x" }, "path": func(f *ObservedFolder) { f.Path = "/x" },
		"type": func(f *ObservedFolder) { f.Type = "sendonly" }, "perms": func(f *ObservedFolder) { f.IgnorePerms = false },
		"watcher": func(f *ObservedFolder) { f.FSWatcherEnabled = false }, "rescan": func(f *ObservedFolder) { f.RescanIntervalS = 1 },
		"puller": func(f *ObservedFolder) { f.PullerMaxPendingKiB = 1 }, "progress": func(f *ObservedFolder) { f.ScanProgressIntervalS = 1 },
		"versioning": func(f *ObservedFolder) { f.Versioning.Type = "simple" },
		"param":      func(f *ObservedFolder) { f.Versioning.Params["maxAge"] = "1" },
		"devices":    func(f *ObservedFolder) { f.Devices = nil },
	}
	for name, mutate := range mutations {
		observed := observedFrom(t, want)
		mutate(&observed)
		if folderConverged(observed, want) {
			t.Errorf("%s drift not detected", name)
		}
	}
	wantDevice := testDevice(deviceAlice, "Alice")
	if !deviceConverged(observedDevice(t, wantDevice), wantDevice) {
		t.Fatal("identical device did not converge")
	}
	for name, mutate := range map[string]func(*ObservedDevice){
		"name": func(d *ObservedDevice) { d.Name = "x" }, "addresses": func(d *ObservedDevice) { d.Addresses = nil },
		"auto": func(d *ObservedDevice) { d.AutoAcceptFolders = true }, "connections": func(d *ObservedDevice) { d.NumConnections = 5 },
	} {
		observed := observedDevice(t, wantDevice)
		mutate(&observed)
		if deviceConverged(observed, wantDevice) {
			t.Errorf("%s drift not detected", name)
		}
	}
}

func TestVerifySyncthingConfigurationReportsNonConvergenceAndRetention(t *testing.T) {
	noSleep(t)
	previous := syncthingVerifyAttempts
	syncthingVerifyAttempts = 1
	defer func() { syncthingVerifyAttempts = previous }()
	folder, device := testFolder("alice", deviceAlice), testDevice(deviceAlice, "Alice")
	desired := desiredOf([]SyncthingFolder{folder}, []SyncthingDevice{device})

	api := newFakeST(t)
	drifted := observedFrom(t, folder)
	drifted.Type = "sendonly"
	api.folders[folder.ID.String()], api.devices[device.DeviceID] = drifted, observedDevice(t, device)
	wantError(t, VerifySyncthingConfiguration(api, desired, nil, nil), "folder nas-alice-backup did not converge")

	api = newFakeST(t)
	driftedDevice := observedDevice(t, device)
	driftedDevice.Name = "other"
	api.folders[folder.ID.String()], api.devices[device.DeviceID] = observedFrom(t, folder), driftedDevice
	wantError(t, VerifySyncthingConfiguration(api, desired, nil, nil), "device "+deviceAlice+" did not converge")

	api = newFakeST(t)
	api.folders["nas-old-backup"] = ObservedFolder{ID: "nas-old-backup"}
	wantError(t, VerifySyncthingConfiguration(api, DesiredSet{}, map[string]struct{}{"nas-old-backup": {}}, nil), "retained removed managed folder(s): nas-old-backup")
	api = newFakeST(t)
	api.devices[devID(deviceBob)] = ObservedDevice{DeviceID: devID(deviceBob)}
	wantError(t, VerifySyncthingConfiguration(api, DesiredSet{}, nil, map[DeviceID]struct{}{devID(deviceBob): {}}), "retained removed managed device(s): "+deviceBob)
}

type lateConvergence struct {
	*fakeST
	reads int
	fix   func()
}

func (l *lateConvergence) Folders() ([]ObservedFolder, error) {
	l.reads++
	if l.reads == 2 {
		l.fix()
	}
	return l.fakeST.Folders()
}

func TestVerifySyncthingConfigurationWaitsForConvergence(t *testing.T) {
	record := noSleep(t)
	folder, device := testFolder("alice", deviceAlice), testDevice(deviceAlice, "Alice")
	api := newFakeST(t)
	stale := observedFrom(t, folder)
	stale.Label = "Old"
	api.folders[folder.ID.String()], api.devices[device.DeviceID] = stale, observedDevice(t, device)
	late := &lateConvergence{fakeST: api, fix: func() { api.folders[folder.ID.String()] = observedFrom(t, folder) }}
	noError(t, VerifySyncthingConfiguration(late, desiredOf([]SyncthingFolder{folder}, []SyncthingDevice{device}), nil, nil))
	if !reflect.DeepEqual(record.durations, []time.Duration{500 * time.Millisecond}) {
		t.Fatalf("sleeps = %v", record.durations)
	}
}

type brokenFolders struct{ *fakeST }

func (brokenFolders) Folders() ([]ObservedFolder, error) {
	return []ObservedFolder{{ID: "a"}, {ID: "a"}}, nil
}

func TestVerifySyncthingConfigurationRejectsInvalidReadbackWithoutRetry(t *testing.T) {
	record := noSleep(t)
	err := VerifySyncthingConfiguration(brokenFolders{newFakeST(t)}, DesiredSet{}, nil, nil)
	wantError(t, err, "duplicate identifier")
	if len(record.durations) != 0 {
		t.Fatalf("sleeps = %v", record.durations)
	}
}

func TestEnsureSyncthingFolderRejectsPathsOutsideTheExpectedTree(t *testing.T) {
	root := t.TempDir()
	for path, message := range map[string]string{
		"/elsewhere/users/a/syncthing":            "outside the managed share root",
		root + "/wrong/a/syncthing":               "Unexpected managed Syncthing folder",
		root + "/users/a/syncthing/extra":         "Unexpected managed Syncthing folder",
		root + "/users/a/other":                   "Unexpected managed Syncthing folder",
		root + "/users/../users/a/syncthing":      "Unexpected managed Syncthing folder",
		root + "/users/-bad/syncthing":            "Unsafe personal-share username",
		root + "/users/a b/syncthing":             "Unsafe personal-share username",
		"relative/users/a/syncthing":              "outside the managed share root",
		filepath.Dir(root) + "/users/a/syncthing": "outside the managed share root",
	} {
		wantError(t, EnsureSyncthingFolder(root, path), message)
	}
}

func TestEnsureSyncthingFolderRefusesMissingAndSymlinkedParents(t *testing.T) {
	root := t.TempDir()
	path := root + "/users/alice/syncthing"
	wantError(t, EnsureSyncthingFolder(root, path), "does not exist or is unsafe")
	outside := t.TempDir()
	noError(t, os.Mkdir(filepath.Join(root, "users"), 0o755))
	noError(t, os.Symlink(outside, filepath.Join(root, "users", "alice")))
	wantError(t, EnsureSyncthingFolder(root, path), "does not exist or is unsafe")
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Fatalf("a symlinked account directory was written through: %v", entries)
	}
	wantError(t, EnsureSyncthingFolder(filepath.Join(root, "missing"), filepath.Join(root, "missing/users/alice/syncthing")), "Unable to create safe Syncthing folder")
}

func TestReconcileSyncthingDisabledIsSideEffectFree(t *testing.T) {
	f := newST(t)
	f.r.Cfg.SyncthingEnabled = false
	result, err := f.r.Reconcile(IdentityModel{})
	noError(t, err)
	if result != (ReconcileResult{}) || len(f.api.calls) != 0 {
		t.Fatalf("result=%+v calls=%v", result, f.api.calls)
	}
	f.r.Cfg.SyncthingEnabled = true
	f.r.Cfg.SyncthingURL, f.r.Cfg.SyncthingURLError = BaseURL{}, "not resolved"
	_, err = f.r.Reconcile(IdentityModel{})
	wantError(t, err, "endpoint is unavailable")
}

func TestUnreadableAuthorityAbortsReconciliationBeforeAnySyncthingMutation(t *testing.T) {
	f := newST(t)
	effective := filepath.Join(t.TempDir(), "effective.json")
	writeFile(t, effective, "{not json")
	t.Setenv("NAS_V2_EFFECTIVE", effective)
	model := IdentityModel{Users: []ModelUser{modelUser("alice", []string{"application.syncthing.access"}, "bad-device-payload")}}
	if _, err := f.r.Reconcile(model); err == nil {
		t.Fatal("reconciliation proceeded with unreadable authority")
	}
	if len(f.api.calls) != 0 || f.journalExists() {
		t.Fatalf("calls=%v journal=%v", f.api.calls, f.journalExists())
	}
}

func TestReconcileFromAModelUsesDesiredStateAndTheFolderGuard(t *testing.T) {
	withAbsentAuthority(t)
	f := newST(t)
	var guarded []string
	f.r.EnsureFolder = func(path string) error { guarded = append(guarded, path); return nil }
	model := IdentityModel{Users: []ModelUser{modelUser("alice", []string{"application.syncthing.access"}, deviceJSON(deviceAlice, "Alice laptop"))}}
	result, err := f.r.Reconcile(model)
	noError(t, err)
	if result.Folders != 1 || result.Devices != 1 || len(guarded) != 1 || !strings.HasSuffix(guarded[0], "/users/alice/syncthing") {
		t.Fatalf("result=%+v guarded=%v", result, guarded)
	}
}

func TestReconcileSyncthingMutatesRemovesVerifiesAndRestarts(t *testing.T) {
	f := newST(t)
	f.api.restart = true
	f.api.folders["nas-old-backup"] = ObservedFolder{ID: "nas-old-backup", Path: "/old"}
	f.api.folders["manual-folder"] = ObservedFolder{ID: "manual-folder", Path: "/manual"}
	f.api.devices[devID(deviceBob)] = ObservedDevice{DeviceID: devID(deviceBob), Name: "Old"}
	f.api.devices[devID(deviceCarol)] = ObservedDevice{DeviceID: devID(deviceCarol), Name: "Manual"}
	f.writeState(ownedBy("", []string{"nas-old-backup"}, []string{deviceBob}))
	desired := desiredOf([]SyncthingFolder{testFolder("alice", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "Alice")})
	result, err := f.r.ReconcileDesired(desired)
	noError(t, err)
	if result != (ReconcileResult{Folders: 1, Devices: 1, RemovedFolders: 1, RemovedDevices: 1}) {
		t.Fatalf("result = %+v", result)
	}
	if f.journalExists() {
		t.Fatal("journal not removed after commit")
	}
	state := f.readState()
	if len(state.Folders) != 1 || state.Folders[0].String() != "nas-alice-backup" || len(state.Devices) != 1 || len(state.Generation) != 64 {
		t.Fatalf("state = %+v", state)
	}
	mutations := f.api.mutations()
	wantOrder := []string{"PUT device " + deviceAlice, "PUT folder nas-alice-backup", "DELETE folder nas-old-backup", "DELETE device " + deviceBob, "POST restart"}
	if !reflect.DeepEqual(mutations, wantOrder) {
		t.Fatalf("mutations = %v", mutations)
	}
	if _, ok := f.api.folders["manual-folder"]; !ok {
		t.Error("unmanaged folder removed")
	}
	if _, ok := f.api.devices[devID(deviceCarol)]; !ok {
		t.Error("unmanaged device removed")
	}
}

func TestReconcileSyncthingRetainsStillReferencedDevices(t *testing.T) {
	f := newST(t)
	f.api.devices[devID(deviceBob)] = ObservedDevice{DeviceID: devID(deviceBob), Name: "Old"}
	f.api.deleteErr["device:"+deviceBob] = &SyncError{Msg: "conflict", Status: 409}
	f.writeState(ownedBy("", nil, []string{deviceBob}))
	result, err := f.r.ReconcileDesired(newDesiredSet())
	noError(t, err)
	if result.RemovedDevices != 0 {
		t.Fatalf("result = %+v", result)
	}
	if state := f.readState(); len(state.Devices) != 1 || state.Devices[0] != devID(deviceBob) {
		t.Fatalf("state = %+v", state)
	}
	if !strings.Contains(f.err.String(), "retaining "+deviceBob) {
		t.Fatalf("stderr = %q", f.err.String())
	}
	f.api.deleteErr["device:"+deviceBob] = &SyncError{Msg: "boom", Status: 500}
	_, err = f.r.ReconcileDesired(newDesiredSet())
	wantError(t, err, "boom")
}

func TestReconcileSkipsDeletionOfOwnedObjectsAlreadyAbsent(t *testing.T) {
	f := newST(t)
	f.writeState(ownedBy("", []string{"nas-missing-backup"}, []string{deviceBob}))
	_, err := f.r.ReconcileDesired(newDesiredSet())
	noError(t, err)
	for _, m := range f.api.mutations() {
		t.Errorf("unexpected mutation %s", m)
	}
	state := f.readState()
	if len(state.Folders) != 0 || len(state.Devices) != 0 || f.journalExists() {
		t.Fatalf("state = %+v", state)
	}
}

func TestReconcileToleratesAlreadyRemovedFolders(t *testing.T) {
	f := newST(t)
	f.api.folders["nas-old-backup"] = ObservedFolder{ID: "nas-old-backup"}
	f.api.deleteErr["folder:nas-old-backup"] = &SyncError{Msg: "gone", Status: 404}
	f.writeState(ownedBy("", []string{"nas-old-backup"}, nil))
	_, err := f.r.ReconcileDesired(newDesiredSet())
	noError(t, err)
	if !strings.Contains(f.err.String(), "folder nas-old-backup already removed") {
		t.Fatalf("stderr = %q", f.err.String())
	}
	f.api.folders["nas-old-backup"] = ObservedFolder{ID: "nas-old-backup"}
	f.api.deleteErr["folder:nas-old-backup"] = &SyncError{Msg: "denied", Status: 403}
	f.writeState(ownedBy("", []string{"nas-old-backup"}, nil))
	_, err = f.r.ReconcileDesired(newDesiredSet())
	wantError(t, err, "denied")
}

func TestReconcileRecoversAfterJournalCommitBeforeStateCommit(t *testing.T) {
	f := newST(t)
	failStateCommit := true
	f.r.WriteJSON = func(path string, value any) error {
		if path == f.cfg.StatePath.String() && failStateCommit {
			failStateCommit = false
			return errors.New("interrupted state commit")
		}
		return opjournal.AtomicWriteJSON(path, value, 0o600)
	}
	_, err := f.r.ReconcileDesired(newDesiredSet())
	wantError(t, err, "interrupted state commit")
	if _, statErr := os.Stat(f.cfg.StatePath.String()); statErr == nil {
		t.Fatal("state written despite the interruption")
	}
	journal, err := loadReconcileJournal(f.cfg)
	noError(t, err)
	if journal.Phase != "committed" {
		t.Fatalf("journal = %+v", journal)
	}
	result, err := f.r.ReconcileDesired(newDesiredSet())
	noError(t, err)
	if result.Folders != 0 || f.journalExists() {
		t.Fatalf("result=%+v", result)
	}
	if state := f.readState(); state.SchemaVersion != 2 || len(state.Folders) != 0 || len(state.Devices) != 0 {
		t.Fatalf("state = %+v", state)
	}
}

func TestReconcileRecordsRepairedStateAsPreviousStateSoRetryResumes(t *testing.T) {
	folder, device := testFolder("alice", deviceAlice), testDevice(deviceAlice, "Alice")
	desired := desiredOf([]SyncthingFolder{folder}, []SyncthingDevice{device})
	generation := must(SyncthingGeneration(desired))
	committed := ownedBy(generation, []string{"nas-alice-backup"}, []string{deviceAlice})

	f := newST(t)
	f.api.folders[folder.ID.String()], f.api.devices[device.DeviceID] = observedFrom(t, folder), observedDevice(t, device)
	f.writeState(ownedBy("old", nil, nil))
	noError(t, opjournal.AtomicWriteJSON(f.cfg.SyncthingJournalPath.String(), reconcileJournal{
		SchemaVersion: 1, Phase: "committed", Generation: generation, PreviousState: emptyOwnership(), Desired: desired}, 0o600))
	f.api.failPut = errors.New("interrupted mutation")
	_, err := f.r.ReconcileDesired(desired)
	wantError(t, err, "interrupted mutation")
	prepared := must(loadReconcileJournal(f.cfg))
	if prepared.Phase != "prepared" || !ownershipEqual(prepared.PreviousState, committed) {
		t.Fatalf("journal = %+v", prepared)
	}
	f.api.failPut = nil
	result, err := f.r.ReconcileDesired(desired)
	noError(t, err)
	if result.Folders != 1 || result.Devices != 1 || f.journalExists() || !ownershipEqual(f.readState(), committed) {
		t.Fatalf("result=%+v state=%+v", result, f.readState())
	}
}

func writeReconcileJournal(t *testing.T, f *stFixture, journal reconcileJournal) {
	noError(t, opjournal.AtomicWriteJSON(f.cfg.SyncthingJournalPath.String(), journal, 0o600))
}

func sampleJournal(phase string, previous ownership, retained ...DeviceID) (reconcileJournal, ownership) {
	desired := desiredOf([]SyncthingFolder{testFolder("alice", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "Alice")})
	generation, _ := SyncthingGeneration(desired)
	journal := reconcileJournal{SchemaVersion: 1, Phase: phase, Generation: generation, PreviousState: previous, Desired: desired, RetainedDevices: retained}
	return journal, ownershipOf(generation, desired, retained)
}

func TestRecoverySucceedsWithRetainedDeviceInState(t *testing.T) {
	f := newST(t)
	journal, committed := sampleJournal("mutated", emptyOwnership(), devID(deviceBob))
	writeReconcileJournal(t, f, journal)
	folders, devices, err := f.r.InterruptedOwnership(committed)
	noError(t, err)
	if len(folders) != 0 || len(devices) != 0 || f.journalExists() {
		t.Fatalf("folders=%v devices=%v journal=%v", folders, devices, f.journalExists())
	}
}

func TestInterruptedOwnershipFailsClosedOnMismatches(t *testing.T) {
	for name, tc := range map[string]struct {
		phase    string
		previous ownership
		retained []DeviceID
		state    func(committed ownership) ownership
	}{
		"prepared with mismatched previous state": {"prepared", ownedBy("x", nil, nil), nil, func(c ownership) ownership { return c }},
		"retained missing from state": {"mutated", emptyOwnership(), []DeviceID{devID(deviceBob)}, func(c ownership) ownership {
			c.Devices = c.Devices[:1]
			return c
		}},
		"different generation in state": {"mutated", emptyOwnership(), nil, func(c ownership) ownership { c.Generation = "other"; return c }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newST(t)
			journal, committed := sampleJournal(tc.phase, tc.previous, tc.retained...)
			writeReconcileJournal(t, f, journal)
			before := readFileString(t, f.cfg.SyncthingJournalPath.String())
			_, _, err := f.r.InterruptedOwnership(tc.state(committed))
			wantError(t, err, "does not match committed ownership state")
			if readFileString(t, f.cfg.SyncthingJournalPath.String()) != before {
				t.Fatal("journal modified")
			}
		})
	}
}

func TestInterruptedOwnershipRejectsInvalidJournals(t *testing.T) {
	good, _ := sampleJournal("prepared", emptyOwnership())
	encode := func(edit func(map[string]any)) string {
		var generic map[string]any
		noError(t, json.Unmarshal([]byte(asJSON(t, good)), &generic))
		edit(generic)
		return asJSON(t, generic)
	}
	for name, content := range map[string]string{
		"unknown phase":      encode(func(m map[string]any) { m["phase"] = "weird" }),
		"wrong schema":       encode(func(m map[string]any) { m["schemaVersion"] = 9 }),
		"float schema":       encode(func(m map[string]any) { m["schemaVersion"] = 1.5 }),
		"unknown field":      encode(func(m map[string]any) { m["extra"] = 1 }),
		"desired missing":    encode(func(m map[string]any) { delete(m, "desired") }),
		"folders not object": encode(func(m map[string]any) { m["desired"].(map[string]any)["folders"] = []any{} }),
		"unsafe folder key": encode(func(m map[string]any) {
			m["desired"].(map[string]any)["folders"] = map[string]any{"manual": map[string]any{}}
		}),
		"generation mismatch": encode(func(m map[string]any) { m["generation"] = "0" }),
		"bad retained":        encode(func(m map[string]any) { m["retainedDevices"] = []any{1} }),
		"not json":            `{`,
	} {
		f := newST(t)
		writeFile(t, f.cfg.SyncthingJournalPath.String(), content)
		if _, _, err := f.r.InterruptedOwnership(emptyOwnership()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := newST(t)
	folders, devices, err := f.r.InterruptedOwnership(emptyOwnership())
	noError(t, err)
	if len(folders) != 0 || len(devices) != 0 {
		t.Fatal("absent journal reported ownership")
	}
}

func TestReconcileRejectsUnmanagedCollisionsBeforeMutation(t *testing.T) {
	desired := desiredOf([]SyncthingFolder{testFolder("alice", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "Alice")})
	for name, setup := range map[string]struct {
		build   func(*fakeST)
		message string
	}{
		"folder": {func(s *fakeST) {
			s.folders["nas-alice-backup"] = ObservedFolder{ID: "nas-alice-backup", Path: "/manual"}
		}, "unmanaged Syncthing folder"},
		"device": {func(s *fakeST) {
			s.devices[devID(deviceAlice)] = ObservedDevice{DeviceID: devID(deviceAlice), Name: "Manual"}
		}, "unmanaged Syncthing device"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newST(t)
			setup.build(f.api)
			f.writeState(emptyOwnership())
			_, err := f.r.ReconcileDesired(desired)
			wantError(t, err, setup.message)
			if len(f.api.mutations()) != 0 || f.journalExists() {
				t.Fatalf("mutations=%v journal=%v", f.api.mutations(), f.journalExists())
			}
		})
	}
}

func TestReconcileResumesObjectsRecordedByInterruptedJournal(t *testing.T) {
	folder, device := testFolder("alice", deviceAlice), testDevice(deviceAlice, "Alice")
	desired := desiredOf([]SyncthingFolder{folder}, []SyncthingDevice{device})
	f := newST(t)
	f.api.folders[folder.ID.String()], f.api.devices[device.DeviceID] = observedFrom(t, folder), observedDevice(t, device)
	journal, _ := sampleJournal("mutated", emptyOwnership())
	writeReconcileJournal(t, f, journal)
	result, err := f.r.ReconcileDesired(desired)
	noError(t, err)
	if result.Folders != 1 || f.journalExists() {
		t.Fatalf("result = %+v", result)
	}
	if state := f.readState(); len(state.Folders) != 1 || state.Folders[0] != folder.ID {
		t.Fatalf("state = %+v", state)
	}
}

func TestReconcileCreatesFoldersThroughTheFolderGuard(t *testing.T) {
	f := newST(t)
	var guarded []string
	f.r.EnsureFolder = func(path string) error { guarded = append(guarded, path); return nil }
	desired := desiredOf([]SyncthingFolder{testFolder("a"), testFolder("b")}, nil)
	_, err := f.r.ReconcileDesired(desired)
	noError(t, err)
	sort.Strings(guarded)
	if !reflect.DeepEqual(guarded, []string{"/shares/users/a/syncthing", "/shares/users/b/syncthing"}) {
		t.Fatalf("guarded = %v", guarded)
	}
	f2 := newST(t)
	f2.r.EnsureFolder = func(string) error { return syncErr("unsafe folder") }
	_, err = f2.r.ReconcileDesired(desiredOf([]SyncthingFolder{testFolder("c")}, nil))
	wantError(t, err, "unsafe folder")
	for _, m := range f2.api.mutations() {
		if strings.Contains(m, "nas-c-backup") {
			t.Fatalf("folder created despite guard failure: %v", f2.api.mutations())
		}
	}
}

func TestSyncthingGenerationIsStableAndSensitive(t *testing.T) {
	a := desiredOf([]SyncthingFolder{testFolder("a", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "A")})
	b := desiredOf([]SyncthingFolder{testFolder("a", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "A")})
	c := desiredOf([]SyncthingFolder{testFolder("a", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "B")})
	ga, gb, gc := must(SyncthingGeneration(a)), must(SyncthingGeneration(b)), must(SyncthingGeneration(c))
	if ga != gb || ga == gc || len(ga) != 64 {
		t.Fatalf("%s %s %s", ga, gb, gc)
	}
}

func TestOwnershipIsSortedAndComparedStructurally(t *testing.T) {
	desired := desiredOf([]SyncthingFolder{testFolder("b"), testFolder("a")}, []SyncthingDevice{testDevice(deviceBob, "B"), testDevice(deviceAlice, "A")})
	state := ownershipOf("g", desired, []DeviceID{devID(deviceCarol)})
	got := fmt.Sprint(state.Folders, state.Devices)
	if !strings.HasPrefix(got, "[nas-a-backup nas-b-backup]") || len(state.Devices) != 3 || state.Devices[0].String() > state.Devices[1].String() {
		t.Fatalf("state = %s", got)
	}
	other := state
	other.Generation = "h"
	if ownershipEqual(state, other) || !ownershipEqual(state, ownershipOf("g", desired, []DeviceID{devID(deviceCarol)})) {
		t.Fatal("ownershipEqual is wrong")
	}
}
