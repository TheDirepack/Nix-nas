package nasstate

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

// Manager performs state operations for one Config.
type Manager struct {
	cfg      Config
	runner   commandRunner
	hostname func() (string, error)
	euid     func() int
	now      func() time.Time
	lookup   struct {
		user  func(name string) (int, error)
		group func(name string) (int, error)
	}
	fn hooks
}

// hooks are the replaceable steps of export and restore; each defaults to the
// real implementation and exists so recovery ordering can be exercised.
type hooks struct {
	exportBundle     func(output string, includeSensitive bool, quiesce *bool) (*Manifest, error)
	exportUnits      func() ([]string, error)
	captureUnits     func(units []string) (UnitSnapshot, error)
	stopUnits        func(snapshot UnitSnapshot) error
	restoreUnits     func(snapshot UnitSnapshot) error
	reapplyConsumers func(snapshot UnitSnapshot) error
	prepareDatabase  func(registry []Authority, snapshot UnitSnapshot) error
	applyExtracted   func(staging *Staging, manifest *Manifest, restoreAbsence bool) error
	verifyRestored   func(staging *Staging, manifest *Manifest) error
	dumpDatabase     func(target string) error
	restoreDatabase  func(source string) error
	databaseDigest   func() (string, error)
	networkAck       func(staging *Staging, manifest *Manifest, allowed bool) (bool, error)
	journalUpdate    func(status string, apply func(*journalRecord)) error
	syncDirectory    func(path string) error
	contentMatches   func(live, payload string) (bool, error)
}

// New builds a Manager that runs real commands.
func New(cfg Config) *Manager {
	m := &Manager{cfg: cfg, hostname: os.Hostname, euid: os.Geteuid, now: time.Now}
	m.runner = m.defaultRunner
	m.lookup.user = func(name string) (int, error) {
		found, err := user.Lookup(name)
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(found.Uid)
	}
	m.lookup.group = func(name string) (int, error) {
		found, err := user.LookupGroup(name)
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(found.Gid)
	}
	m.fn = hooks{
		exportBundle:     m.exportBundle,
		exportUnits:      m.exportQuiesceUnits,
		captureUnits:     m.captureUnitState,
		stopUnits:        m.stopActiveUnits,
		restoreUnits:     m.restoreUnitState,
		reapplyConsumers: m.reapplyRuntimeConsumers,
		prepareDatabase:  m.prepareDatabaseExport,
		applyExtracted:   m.applyExtracted,
		verifyRestored:   m.verifyRestoredState,
		dumpDatabase:     m.dumpDatabase,
		restoreDatabase:  m.restoreDatabase,
		databaseDigest:   m.databaseComparisonDigest,
		networkAck:       m.requireNetworkRestoreAcknowledgement,
		journalUpdate:    m.restoreJournalUpdate,
		syncDirectory:    nascommon.FsyncDirectory,
		contentMatches:   restoredContentMatches,
	}
	return m
}

func randomHex(bytes int) string {
	buffer := make([]byte, bytes)
	if _, err := rand.Read(buffer); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buffer)
}

func (m *Manager) requireRoot() error {
	if m.euid() != 0 && !m.cfg.AllowUnprivileged {
		return stateErrorf("nas-state export and restore require root")
	}
	return nil
}

// runtimeRoot returns a private staging root; production defaults to
// tmpfs-backed /run.
func (m *Manager) runtimeRoot() (string, error) {
	root := m.cfg.RuntimeRoot
	switch {
	case root != "":
	case m.cfg.AllowUnprivileged && m.euid() != 0:
		root = os.TempDir() + "/nas-state-" + strconv.Itoa(m.euid())
	default:
		root = "/run/nas-state"
	}
	if err := ensurePrivateDirectory(root, "State runtime root", m.euid() == 0); err != nil {
		return "", err
	}
	return root, nil
}

func ensurePrivateDirectory(root, label string, chownRoot bool) error {
	mode, exists, err := lstatMode(root)
	if err != nil {
		return err
	}
	if exists && (mode&os.ModeSymlink != 0 || !mode.IsDir()) {
		return stateErrorf("%s is not a trusted directory: %s", label, root)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// #nosec G302 -- this is a private runtime directory.
	if err := os.Chmod(root, 0o700); err != nil {
		return err
	}
	if chownRoot {
		return os.Chown(root, 0, 0)
	}
	return nil
}

// stateTempDir creates a private staging directory below the runtime root.
func (m *Manager) stateTempDir(prefix string) (string, func(), error) {
	root, err := m.runtimeRoot()
	if err != nil {
		return "", nil, err
	}
	directory, err := os.MkdirTemp(root, prefix)
	if err != nil {
		return "", nil, err
	}
	return directory, func() { removeTree(directory) }, nil
}

func (m *Manager) secureRollbackRoot() error {
	return ensurePrivateDirectory(m.cfg.RollbackRoot, "Rollback root", m.euid() == 0)
}
