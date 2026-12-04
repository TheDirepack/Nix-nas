package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

var (
	syncthingVerifyAttempts = 5
	syncthingVerifyInterval = 500 * time.Millisecond
)

const (
	maxSyncthingFileBytes = 1 << 20
	// ReadFileSubcommand is the hidden argument that makes this binary print
	// one file as the unprivileged Syncthing account.
	ReadFileSubcommand = "__read-syncthing-file"
	childNotFoundExit  = 3
	ownershipVersion   = 2
	journalVersion     = 1
)

// ObservedFolder is a folder as Syncthing reports it.
type ObservedFolder struct {
	ID                    string         `json:"id"`
	Label                 string         `json:"label"`
	Path                  string         `json:"path"`
	Type                  string         `json:"type"`
	Devices               []FolderDevice `json:"devices"`
	IgnorePerms           bool           `json:"ignorePerms"`
	FSWatcherEnabled      bool           `json:"fsWatcherEnabled"`
	RescanIntervalS       int            `json:"rescanIntervalS"`
	PullerMaxPendingKiB   int            `json:"pullerMaxPendingKiB"`
	ScanProgressIntervalS int            `json:"scanProgressIntervalS"`
	Versioning            Versioning     `json:"versioning"`
}

// ObservedDevice is a device as Syncthing reports it.
type ObservedDevice struct {
	DeviceID          DeviceID `json:"deviceID"`
	Name              string   `json:"name"`
	Addresses         []string `json:"addresses"`
	AutoAcceptFolders bool     `json:"autoAcceptFolders"`
	NumConnections    int      `json:"numConnections"`
}

// SyncthingAPI is the typed subset of the Syncthing REST API the reconciler uses.
type SyncthingAPI interface {
	Folders() ([]ObservedFolder, error)
	Devices() ([]ObservedDevice, error)
	PutDevice(SyncthingDevice) error
	PutFolder(SyncthingFolder) error
	DeleteFolder(id string) error
	DeleteDevice(DeviceID) error
	RestartRequired() (bool, error)
	Restart() error
}

// SyncthingClient talks to one pinned Syncthing instance.
type SyncthingClient struct {
	base      BaseURL
	baseError string
	configDir string
	http      *httpDoer
	readFile  func(path string) (string, bool, error)
}

// NewSyncthingClient builds a client for the endpoint pinned in cfg.
func NewSyncthingClient(cfg Config) *SyncthingClient {
	return &SyncthingClient{base: cfg.SyncthingURL, baseError: cfg.SyncthingURLError, configDir: cfg.SyncthingConfigDir.String(),
		http: newHTTPDoer(), readFile: func(path string) (string, bool, error) { return readSyncthingFile(cfg, path) }}
}

func (c *SyncthingClient) call(path, method string, body any) (json.RawMessage, error) {
	if c.base.IsZero() {
		reason := c.baseError
		if reason == "" {
			reason = "not resolved"
		}
		return nil, syncErr("Syncthing endpoint is unavailable: %s", reason)
	}
	key, err := c.apiKey()
	if err != nil {
		return nil, err
	}
	return c.http.JSON(c.base.String()+path, method, body, map[string]string{"X-API-Key": key.Reveal()})
}

var apiKeyPattern = regexp.MustCompile(`<apikey>([^<]+)</apikey>`)

func (c *SyncthingClient) apiKey() (APIKey, error) {
	dedicated, found, err := c.readFile(filepath.Join(c.configDir, "apikey"))
	if err != nil {
		return APIKey{}, err
	}
	if found {
		if value := trimSurroundingWhitespace(dedicated); value != "" {
			return NewAPIKey(value)
		}
	}
	text, found, err := c.readFile(filepath.Join(c.configDir, "config.xml"))
	if err != nil {
		return APIKey{}, err
	}
	if !found {
		return APIKey{}, syncErr("Syncthing API key is unavailable")
	}
	match := apiKeyPattern.FindStringSubmatch(text)
	if match == nil {
		return APIKey{}, syncErr("Syncthing config does not contain an API key")
	}
	return NewAPIKey(match[1])
}

func listJSON[T any](c *SyncthingClient, path, label string) ([]T, error) {
	raw, err := c.call(path, "GET", nil)
	if err != nil {
		return nil, err
	}
	var items []T
	if err := decodeLenient(raw, &items); err != nil || items == nil {
		return nil, syncErr("Syncthing %s configuration did not return a valid list", label)
	}
	return items, nil
}

// Folders lists configured folders.
func (c *SyncthingClient) Folders() ([]ObservedFolder, error) {
	return listJSON[ObservedFolder](c, "/rest/config/folders", "folder")
}

// Devices lists configured devices.
func (c *SyncthingClient) Devices() ([]ObservedDevice, error) {
	return listJSON[ObservedDevice](c, "/rest/config/devices", "device")
}

// PutDevice creates or replaces a device.
func (c *SyncthingClient) PutDevice(device SyncthingDevice) error {
	_, err := c.call("/rest/config/devices/"+url.PathEscape(device.DeviceID.String()), "PUT", device)
	return err
}

// PutFolder creates or replaces a folder.
func (c *SyncthingClient) PutFolder(folder SyncthingFolder) error {
	_, err := c.call("/rest/config/folders/"+url.PathEscape(folder.ID.String()), "PUT", folder)
	return err
}

// DeleteFolder removes a folder.
func (c *SyncthingClient) DeleteFolder(id string) error {
	_, err := c.call("/rest/config/folders/"+url.PathEscape(id), "DELETE", nil)
	return err
}

// DeleteDevice removes a device.
func (c *SyncthingClient) DeleteDevice(id DeviceID) error {
	_, err := c.call("/rest/config/devices/"+url.PathEscape(id.String()), "DELETE", nil)
	return err
}

// RestartRequired reports whether Syncthing needs a restart.
func (c *SyncthingClient) RestartRequired() (bool, error) {
	raw, err := c.call("/rest/config/restart-required", "GET", nil)
	if err != nil {
		return false, err
	}
	var status struct {
		RequiresRestart bool `json:"requiresRestart"`
	}
	if err := decodeLenient(raw, &status); err != nil {
		return false, syncErr("Syncthing restart-required status is malformed")
	}
	return status.RequiresRestart, nil
}

// Restart restarts Syncthing.
func (c *SyncthingClient) Restart() error {
	_, err := c.call("/rest/system/restart", "POST", nil)
	return err
}

// SyncthingReadCommand builds the unprivileged reader child. The Syncthing
// configuration directory belongs to the syncthing account, which can replace
// these files with symlinks; reading them as root would turn that into a read
// of any root-only file, sent back to the Syncthing port.
func SyncthingReadCommand(ctx context.Context, self, path string, uid, gid uint32) *exec.Cmd {
	// #nosec G204 -- invokes the current executable in a fixed child mode as the Syncthing account.
	cmd := exec.CommandContext(ctx, self, ReadFileSubcommand, path)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	return cmd
}

func readSyncthingFile(cfg Config, path string) (string, bool, error) {
	if os.Geteuid() != 0 {
		text, err := readBoundedText(path, maxSyncthingFileBytes)
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return text, err == nil, err
	}
	account, err := user.Lookup(cfg.SyncthingUser.String())
	if err != nil {
		return "", false, syncErr("Syncthing account %q does not exist", cfg.SyncthingUser.String())
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil {
		return "", false, syncErr("Syncthing account %q does not exist", cfg.SyncthingUser.String())
	}
	self, err := os.Executable()
	if err != nil {
		return "", false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := SyncthingReadCommand(ctx, self, path, uint32(uid), uint32(gid))
	output := &cappedBuffer{limit: maxSyncthingFileBytes}
	cmd.Stdout = output
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == childNotFoundExit {
			return "", false, nil
		}
		return "", false, syncErr("Unable to read the Syncthing configuration as the Syncthing account")
	}
	return output.String(), true, nil
}

type cappedBuffer struct {
	limit int
	data  []byte
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.limit - len(b.data); room > 0 {
		b.data = append(b.data, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string { return string(b.data) }

// ReadFileChild is the body of the ReadFileSubcommand child. It refuses to
// run privileged so it can only ever read with the Syncthing account's access.
func ReadFileChild(path string, stdout io.Writer) int {
	if os.Geteuid() == 0 {
		return 1
	}
	text, err := readBoundedText(path, maxSyncthingFileBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return childNotFoundExit
	}
	if err != nil {
		return 1
	}
	if _, err := io.WriteString(stdout, text); err != nil {
		return 1
	}
	return 0
}

// ownership records which Syncthing objects this appliance owns.
type ownership struct {
	SchemaVersion int        `json:"schemaVersion"`
	Generation    string     `json:"generation"`
	Folders       []FolderID `json:"folders"`
	Devices       []DeviceID `json:"devices"`
}

func emptyOwnership() ownership {
	return ownership{SchemaVersion: ownershipVersion, Folders: []FolderID{}, Devices: []DeviceID{}}
}

func ownershipOf(generation string, desired DesiredSet, retained []DeviceID) ownership {
	state := ownership{SchemaVersion: ownershipVersion, Generation: generation, Folders: []FolderID{}, Devices: []DeviceID{}}
	for id := range desired.Folders {
		state.Folders = append(state.Folders, id)
	}
	devices := map[DeviceID]struct{}{}
	for id := range desired.Devices {
		devices[id] = struct{}{}
	}
	for _, id := range retained {
		devices[id] = struct{}{}
	}
	for id := range devices {
		state.Devices = append(state.Devices, id)
	}
	sort.Slice(state.Folders, func(i, j int) bool { return state.Folders[i].s < state.Folders[j].s })
	sort.Slice(state.Devices, func(i, j int) bool { return state.Devices[i].s < state.Devices[j].s })
	return state
}

func ownershipEqual(a, b ownership) bool {
	if a.SchemaVersion != b.SchemaVersion || a.Generation != b.Generation ||
		len(a.Folders) != len(b.Folders) || len(a.Devices) != len(b.Devices) {
		return false
	}
	for i := range a.Folders {
		if a.Folders[i] != b.Folders[i] {
			return false
		}
	}
	for i := range a.Devices {
		if a.Devices[i] != b.Devices[i] {
			return false
		}
	}
	return true
}

type reconcileJournal struct {
	SchemaVersion   int        `json:"schemaVersion"`
	Phase           string     `json:"phase"`
	Generation      string     `json:"generation"`
	PreviousState   ownership  `json:"previousState"`
	Desired         DesiredSet `json:"desired"`
	RetainedDevices []DeviceID `json:"retainedDevices,omitempty"`
}

// loadOwnership reads the ownership state; an absent file is empty ownership.
func loadOwnership(cfg Config) (ownership, error) {
	text, err := readBoundedText(cfg.StatePath.String(), 16<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return emptyOwnership(), nil
	}
	if err != nil {
		return ownership{}, err
	}
	var state ownership
	if err := decodeStrict([]byte(text), &state); err != nil || state.SchemaVersion != ownershipVersion ||
		state.Folders == nil || state.Devices == nil {
		return ownership{}, syncErr("Invalid identity sync state: %s", cfg.StatePath)
	}
	return state, nil
}

func loadReconcileJournal(cfg Config) (*reconcileJournal, error) {
	text, err := readBoundedText(cfg.SyncthingJournalPath.String(), 64<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	invalid := syncErr("Invalid Syncthing reconciliation journal: %s", cfg.SyncthingJournalPath)
	if err != nil {
		return nil, invalid
	}
	var journal reconcileJournal
	if err := decodeStrict([]byte(text), &journal); err != nil || journal.SchemaVersion != journalVersion ||
		journal.Desired.Folders == nil || journal.Desired.Devices == nil || journal.PreviousState.Folders == nil ||
		journal.PreviousState.Devices == nil {
		return nil, invalid
	}
	switch journal.Phase {
	case "prepared", "mutated", "committed":
	default:
		return nil, invalid
	}
	return &journal, nil
}

func removeFileDurable(path string) error {
	if err := os.Remove(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	return nascommon.FsyncDirectory(filepath.Dir(path))
}

// SyncthingGeneration identifies a desired configuration.
func SyncthingGeneration(desired DesiredSet) (string, error) {
	payload, err := json.Marshal(desired)
	if err != nil {
		return "", err
	}
	return sha256Hex(payload), nil
}

func foldersByID(items []ObservedFolder) (map[string]ObservedFolder, error) {
	out := make(map[string]ObservedFolder, len(items))
	for _, item := range items {
		if item.ID == "" {
			return nil, syncErr("Syncthing folder configuration contains an invalid object")
		}
		if _, dup := out[item.ID]; dup {
			return nil, syncErr("Syncthing folder configuration contains duplicate identifier %s", item.ID)
		}
		out[item.ID] = item
	}
	return out, nil
}

func devicesByID(items []ObservedDevice) (map[DeviceID]ObservedDevice, error) {
	out := make(map[DeviceID]ObservedDevice, len(items))
	for _, item := range items {
		if item.DeviceID.s == "" {
			return nil, syncErr("Syncthing device configuration contains an invalid object")
		}
		if _, dup := out[item.DeviceID]; dup {
			return nil, syncErr("Syncthing device configuration contains duplicate identifier %s", item.DeviceID)
		}
		out[item.DeviceID] = item
	}
	return out, nil
}

func stringsEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// folderConverged reports whether observed carries every desired setting.
// Observed devices may include more than the desired ones, and Syncthing may
// add versioning parameters of its own.
func folderConverged(observed ObservedFolder, want SyncthingFolder) bool {
	if observed.Label != want.Label || observed.Path != want.Path || observed.Type != want.Type ||
		observed.IgnorePerms != want.IgnorePerms || observed.FSWatcherEnabled != want.FSWatcherEnabled ||
		observed.RescanIntervalS != want.RescanIntervalS || observed.PullerMaxPendingKiB != want.PullerMaxPendingKiB ||
		observed.ScanProgressIntervalS != want.ScanProgressIntervalS || observed.Versioning.Type != want.Versioning.Type {
		return false
	}
	for key, value := range want.Versioning.Params {
		if got, ok := observed.Versioning.Params[key]; !ok || got != value {
			return false
		}
	}
	shared := map[DeviceID]struct{}{}
	for _, device := range observed.Devices {
		shared[device.DeviceID] = struct{}{}
	}
	for _, device := range want.Devices {
		if _, ok := shared[device.DeviceID]; !ok {
			return false
		}
	}
	return true
}

func deviceConverged(observed ObservedDevice, want SyncthingDevice) bool {
	return observed.Name == want.Name && observed.AutoAcceptFolders == want.AutoAcceptFolders &&
		observed.NumConnections == want.NumConnections && stringsEqual(observed.Addresses, want.Addresses)
}

type observedSets struct {
	folders map[string]ObservedFolder
	devices map[DeviceID]ObservedDevice
}

func readObserved(api SyncthingAPI) (observedSets, error) {
	folders, err := api.Folders()
	if err != nil {
		return observedSets{}, err
	}
	devices, err := api.Devices()
	if err != nil {
		return observedSets{}, err
	}
	var sets observedSets
	if sets.folders, err = foldersByID(folders); err != nil {
		return observedSets{}, err
	}
	if sets.devices, err = devicesByID(devices); err != nil {
		return observedSets{}, err
	}
	return sets, nil
}

// VerifySyncthingConfiguration polls the live configuration until it
// converges on the desired objects and no removed object remains.
func VerifySyncthingConfiguration(api SyncthingAPI, desired DesiredSet, removedFolders map[string]struct{}, removedDevices map[DeviceID]struct{}) error {
	for attempt := 0; attempt < syncthingVerifyAttempts; attempt++ {
		observed, err := readObserved(api)
		if err != nil {
			return err
		}
		problem := ""
		for _, id := range sortedFolderIDs(desired.Folders) {
			if seen, ok := observed.folders[id.s]; !ok || !folderConverged(seen, desired.Folders[id]) {
				problem = fmt.Sprintf("Syncthing folder %s did not converge to the desired configuration", id)
				break
			}
		}
		if problem == "" {
			for _, id := range sortedDeviceIDs(desired.Devices) {
				if seen, ok := observed.devices[id]; !ok || !deviceConverged(seen, desired.Devices[id]) {
					problem = fmt.Sprintf("Syncthing device %s did not converge to the desired configuration", id)
					break
				}
			}
		}
		var retained []string
		for id := range removedFolders {
			if _, ok := observed.folders[id]; ok {
				retained = append(retained, id)
			}
		}
		sort.Strings(retained)
		if problem == "" && len(retained) > 0 {
			problem = "Syncthing retained removed managed folder(s): " + strings.Join(retained, ", ")
		}
		retained = nil
		for id := range removedDevices {
			if _, ok := observed.devices[id]; ok {
				retained = append(retained, id.s)
			}
		}
		sort.Strings(retained)
		if problem == "" && len(retained) > 0 {
			problem = "Syncthing retained removed managed device(s): " + strings.Join(retained, ", ")
		}
		if problem == "" {
			return nil
		}
		if attempt+1 >= syncthingVerifyAttempts {
			return syncErr("%s", problem)
		}
		sleep(syncthingVerifyInterval)
	}
	return nil
}

func sortedFolderIDs(m map[FolderID]SyncthingFolder) []FolderID {
	out := make([]FolderID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

func sortedDeviceIDs(m map[DeviceID]SyncthingDevice) []DeviceID {
	out := make([]DeviceID, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

func pathComponents(p string) []string {
	var parts []string
	for _, part := range strings.Split(p, "/") {
		if part != "" && part != "." {
			parts = append(parts, part)
		}
	}
	return parts
}

// EnsureSyncthingFolder creates the receive folder of one personal share
// with descriptor-relative, non-following operations: the share root, users
// and the account directory must already exist as real directories.
func EnsureSyncthingFolder(shareRoot, path string) error {
	rootParts, parts := pathComponents(shareRoot), pathComponents(path)
	if !strings.HasPrefix(shareRoot, "/") || !strings.HasPrefix(path, "/") || len(parts) < len(rootParts) {
		return syncErr("Syncthing folder is outside the managed share root: %s", path)
	}
	for i, part := range rootParts {
		if parts[i] != part {
			return syncErr("Syncthing folder is outside the managed share root: %s", path)
		}
	}
	relative := parts[len(rootParts):]
	if len(relative) != 3 || relative[0] != "users" || relative[2] != "syncthing" {
		return syncErr("Unexpected managed Syncthing folder path: %s", path)
	}
	username, err := NewUsername(relative[1])
	if err != nil {
		return syncErrFrom(err, "Unsafe personal-share username in path: %s", path)
	}

	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	var descriptors []int
	defer func() {
		for i := len(descriptors) - 1; i >= 0; i-- {
			_ = unix.Close(descriptors[i])
		}
	}()
	wrap := func(err error) error {
		return syncErrFrom(err, "Unable to create safe Syncthing folder %s: %s", path, err)
	}
	current, err := unix.Open(shareRoot, flags, 0)
	if err != nil {
		return wrap(err)
	}
	descriptors = append(descriptors, current)
	for _, component := range []string{"users", username.String()} {
		next, err := unix.Openat(current, component, flags, 0)
		if err != nil {
			return syncErrFrom(err, "CopyParty personal-share directory does not exist or is unsafe for Syncthing: %s",
				filepath.Dir(path))
		}
		current = next
		descriptors = append(descriptors, current)
	}
	if err := unix.Mkdirat(current, "syncthing", 0o2770); err != nil && !errors.Is(err, unix.EEXIST) {
		return wrap(err)
	}
	leaf, err := unix.Openat(current, "syncthing", flags, 0)
	if err != nil {
		return wrap(err)
	}
	descriptors = append(descriptors, leaf)
	owner, err := user.Lookup("syncthing")
	if err != nil {
		return wrap(err)
	}
	group, err := user.LookupGroup("copyparty")
	if err != nil {
		return wrap(err)
	}
	uid, uidErr := strconv.Atoi(owner.Uid)
	gid, gidErr := strconv.Atoi(group.Gid)
	if uidErr != nil || gidErr != nil {
		return wrap(errors.New("invalid account identifiers"))
	}
	if err := unix.Fchown(leaf, uid, gid); err != nil {
		return wrap(err)
	}
	if err := unix.Fchmod(leaf, 0o2770); err != nil {
		return wrap(err)
	}
	return nil
}

// SyncthingReconciler reconciles Authentik-owned Syncthing objects.
type SyncthingReconciler struct {
	Cfg          Config
	API          SyncthingAPI
	EnsureFolder func(path string) error
	WriteJSON    func(path string, value any) error
}

// NewSyncthingReconciler wires the production dependencies.
func NewSyncthingReconciler(cfg Config) *SyncthingReconciler {
	return &SyncthingReconciler{Cfg: cfg, API: NewSyncthingClient(cfg),
		EnsureFolder: func(path string) error { return EnsureSyncthingFolder(cfg.ShareRoot.String(), path) }}
}

func (r *SyncthingReconciler) write(path syspath.Abs, value any) error {
	if r.WriteJSON != nil {
		return r.WriteJSON(path.String(), value)
	}
	return opjournal.AtomicWriteJSON(path.String(), value, 0o600)
}

func folderKeySet(m map[FolderID]SyncthingFolder) map[string]struct{} {
	out := make(map[string]struct{}, len(m))
	for id := range m {
		out[id.s] = struct{}{}
	}
	return out
}

func deviceKeySet(m map[DeviceID]SyncthingDevice) map[DeviceID]struct{} {
	out := make(map[DeviceID]struct{}, len(m))
	for id := range m {
		out[id] = struct{}{}
	}
	return out
}

// InterruptedOwnership returns objects recorded by an interrupted run and
// repairs the state file when the journal committed before the state did.
func (r *SyncthingReconciler) InterruptedOwnership(state ownership) (map[string]struct{}, map[DeviceID]struct{}, error) {
	empty := func() (map[string]struct{}, map[DeviceID]struct{}, error) {
		return map[string]struct{}{}, map[DeviceID]struct{}{}, nil
	}
	journal, err := loadReconcileJournal(r.Cfg)
	if err != nil {
		return nil, nil, err
	}
	if journal == nil {
		return empty()
	}
	if journal.Phase == "committed" {
		// The journal commits before the state write, so a crash here leaves
		// the journal authoritative and the state stale.
		expected := ownershipOf(journal.Generation, journal.Desired, journal.RetainedDevices)
		if !ownershipEqual(state, expected) {
			if err := r.write(r.Cfg.StatePath, expected); err != nil {
				return nil, nil, err
			}
		}
		return folderKeySet(journal.Desired.Folders), deviceKeySet(journal.Desired.Devices), nil
	}
	generation, err := SyncthingGeneration(journal.Desired)
	if err != nil {
		return nil, nil, err
	}
	if journal.Generation != generation {
		return nil, nil, syncErr("Syncthing reconciliation journal generation does not match its desired configuration")
	}
	if !ownershipEqual(journal.PreviousState, state) {
		if journal.Phase == "mutated" &&
			ownershipEqual(state, ownershipOf(journal.Generation, journal.Desired, journal.RetainedDevices)) {
			// State is durable before the final journal write; recover only an
			// exact committed ownership snapshot, not a generation label.
			if err := removeFileDurable(r.Cfg.SyncthingJournalPath.String()); err != nil {
				return nil, nil, err
			}
			return empty()
		}
		return nil, nil, syncErr("Syncthing reconciliation journal does not match committed ownership state")
	}
	return folderKeySet(journal.Desired.Folders), deviceKeySet(journal.Desired.Devices), nil
}

func (r *SyncthingReconciler) endpointError() error {
	if !r.Cfg.SyncthingURL.IsZero() {
		return nil
	}
	reason := r.Cfg.SyncthingURLError
	if reason == "" {
		reason = "not resolved"
	}
	return syncErr("Syncthing endpoint is unavailable: %s", reason)
}

// ReconcileResult counts the reconciled Syncthing objects.
type ReconcileResult struct {
	Folders        int `json:"folders"`
	Devices        int `json:"devices"`
	RemovedFolders int `json:"removedFolders"`
	RemovedDevices int `json:"removedDevices"`
}

// Reconcile applies the model's Syncthing desired state when Syncthing is enabled.
func (r *SyncthingReconciler) Reconcile(model IdentityModel) (ReconcileResult, error) {
	if !r.Cfg.SyncthingEnabled {
		return ReconcileResult{}, nil
	}
	if err := r.endpointError(); err != nil {
		return ReconcileResult{}, err
	}
	desired, err := DesiredSyncthing(model, r.Cfg.ShareRoot)
	if err != nil {
		return ReconcileResult{}, err
	}
	return r.ReconcileDesired(desired)
}

func isMissingOrReferenced(err error, codes ...int) bool {
	status := HTTPStatus(err)
	for _, code := range codes {
		if status == code {
			return true
		}
	}
	return false
}

// ReconcileDesired reconciles an explicit desired set.
func (r *SyncthingReconciler) ReconcileDesired(desired DesiredSet) (ReconcileResult, error) {
	cfg, api := r.Cfg, r.API
	state, err := loadOwnership(cfg)
	if err != nil {
		return ReconcileResult{}, err
	}
	oldFolders, oldDevices := map[string]struct{}{}, map[DeviceID]struct{}{}
	collect := func(state ownership) {
		for _, id := range state.Folders {
			oldFolders[id.s] = struct{}{}
		}
		for _, id := range state.Devices {
			oldDevices[id] = struct{}{}
		}
	}
	collect(state)
	interruptedFolders, interruptedDevices, err := r.InterruptedOwnership(state)
	if err != nil {
		return ReconcileResult{}, err
	}
	// The repair rewrites the state file; reload it so previousState records
	// what a retry will compare against.
	if state, err = loadOwnership(cfg); err != nil {
		return ReconcileResult{}, err
	}
	for id := range interruptedFolders {
		oldFolders[id] = struct{}{}
	}
	for id := range interruptedDevices {
		oldDevices[id] = struct{}{}
	}
	observed, err := readObserved(api)
	if err != nil {
		return ReconcileResult{}, err
	}

	// Objects deleted externally must not count as owned for the unmanaged
	// guard, or newly desired objects would be falsely rejected.
	var unmanagedFolders, unmanagedDevices []string
	for id := range desired.Folders {
		_, seen := observed.folders[id.s]
		_, owned := oldFolders[id.s]
		if seen && !owned {
			unmanagedFolders = append(unmanagedFolders, id.s)
		}
	}
	for id := range desired.Devices {
		_, seen := observed.devices[id]
		_, owned := oldDevices[id]
		if seen && !owned {
			unmanagedDevices = append(unmanagedDevices, id.s)
		}
	}
	sort.Strings(unmanagedFolders)
	sort.Strings(unmanagedDevices)
	if len(unmanagedFolders) > 0 {
		return ReconcileResult{}, syncErr("Refusing to replace unmanaged Syncthing folder(s): %s", strings.Join(unmanagedFolders, ", "))
	}
	if len(unmanagedDevices) > 0 {
		return ReconcileResult{}, syncErr("Refusing to replace unmanaged Syncthing device(s): %s", strings.Join(unmanagedDevices, ", "))
	}

	generation, err := SyncthingGeneration(desired)
	if err != nil {
		return ReconcileResult{}, err
	}
	journal := reconcileJournal{SchemaVersion: journalVersion, Phase: "prepared", Generation: generation,
		PreviousState: state, Desired: desired}
	if err := r.write(cfg.SyncthingJournalPath, journal); err != nil {
		return ReconcileResult{}, err
	}
	for _, id := range sortedDeviceIDs(desired.Devices) {
		if err := api.PutDevice(desired.Devices[id]); err != nil {
			return ReconcileResult{}, err
		}
	}
	for _, id := range sortedFolderIDs(desired.Folders) {
		folder := desired.Folders[id]
		if err := r.ensureFolder(folder.Path); err != nil {
			return ReconcileResult{}, err
		}
		if err := api.PutFolder(folder); err != nil {
			return ReconcileResult{}, err
		}
	}
	removedFolders := map[string]struct{}{}
	for id := range oldFolders {
		if _, keep := desired.Folders[FolderID{s: id}]; !keep {
			removedFolders[id] = struct{}{}
		}
	}
	var foldersToDelete []string
	for id := range removedFolders {
		if _, seen := observed.folders[id]; seen {
			foldersToDelete = append(foldersToDelete, id)
		}
	}
	sort.Strings(foldersToDelete)
	for _, id := range foldersToDelete {
		if err := api.DeleteFolder(id); err != nil {
			if !isMissingOrReferenced(err, 404) {
				return ReconcileResult{}, err
			}
			fmt.Fprintf(cfg.stderr(), "nas-identity-sync: folder %s already removed: %s\n", id, err)
		}
	}
	removedDevices, retainedDevices := map[DeviceID]struct{}{}, map[DeviceID]struct{}{}
	var staleDevices []DeviceID
	for id := range oldDevices {
		_, keep := desired.Devices[id]
		_, seen := observed.devices[id]
		if !keep && seen {
			staleDevices = append(staleDevices, id)
		}
	}
	sort.Slice(staleDevices, func(i, j int) bool { return staleDevices[i].s < staleDevices[j].s })
	for _, id := range staleDevices {
		if err := api.DeleteDevice(id); err != nil {
			if !isMissingOrReferenced(err, 404, 409) {
				return ReconcileResult{}, err
			}
			fmt.Fprintf(cfg.stderr(), "nas-identity-sync: retaining %s: %s\n", id, err)
			retainedDevices[id] = struct{}{}
			continue
		}
		removedDevices[id] = struct{}{}
	}
	journal.Phase = "mutated"
	journal.RetainedDevices = sortedDevicePtrs(retainedDevices)
	if err := r.write(cfg.SyncthingJournalPath, journal); err != nil {
		return ReconcileResult{}, err
	}
	if err := VerifySyncthingConfiguration(api, desired, removedFolders, removedDevices); err != nil {
		return ReconcileResult{}, err
	}
	restart, err := api.RestartRequired()
	if err != nil {
		return ReconcileResult{}, err
	}
	if restart {
		if err := api.Restart(); err != nil {
			return ReconcileResult{}, err
		}
	}
	journal.Phase = "committed"
	if err := r.write(cfg.SyncthingJournalPath, journal); err != nil {
		return ReconcileResult{}, err
	}
	if err := r.write(cfg.StatePath, ownershipOf(generation, desired, journal.RetainedDevices)); err != nil {
		return ReconcileResult{}, err
	}
	if err := removeFileDurable(cfg.SyncthingJournalPath.String()); err != nil {
		return ReconcileResult{}, err
	}
	return ReconcileResult{Folders: len(desired.Folders), Devices: len(desired.Devices),
		RemovedFolders: len(removedFolders), RemovedDevices: len(removedDevices)}, nil
}

func sortedDevicePtrs(set map[DeviceID]struct{}) []DeviceID {
	out := make([]DeviceID, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].s < out[j].s })
	return out
}

func (r *SyncthingReconciler) ensureFolder(path string) error {
	if r.EnsureFolder != nil {
		return r.EnsureFolder(path)
	}
	return EnsureSyncthingFolder(r.Cfg.ShareRoot.String(), path)
}
