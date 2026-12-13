// Package oplock implements the single appliance mutation flock.
package oplock

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const (
	LockPathName         = "operation.lock"
	CoordinationTokenEnv = "NAS_OPERATION_COORDINATION_TOKEN" // #nosec G101 -- environment variable name
	metadataReadLimit    = 4096
	bootIDPath           = "/proc/sys/kernel/random/boot_id"
)

// OperationRoot is the lock directory; NAS_OPERATION_ROOT overrides it.
var OperationRoot = defaultRoot()

// @ mayInit
func defaultRoot() string {
	if value, ok := os.LookupEnv("NAS_OPERATION_ROOT"); ok {
		if value == "" {
			return "."
		}
		return value
	}
	return "/run/nas-operations"
}

var knownClasses = map[string]struct{}{
	"appliance": {}, "first-start": {}, "identity": {}, "network": {}, "runtime": {},
	"secrets": {}, "state": {}, "storage": {}, "update": {},
}

// KnownClasses returns the sorted operation class names.
func KnownClasses() []string {
	names := make([]string, 0, len(knownClasses))
	for name := range knownClasses {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// OperationBusyError reports that another privileged mutation owns the lock.
type OperationBusyError struct{ Message string }

func (e *OperationBusyError) Error() string { return e.Message }

// ValueError reports invalid caller input (Python ValueError).
type ValueError struct{ Message string }

func (e *ValueError) Error() string { return e.Message }

// PermissionError reports an inaccessible operation root (Python PermissionError).
type PermissionError struct{ Message string }

func (e *PermissionError) Error() string        { return e.Message }
func (e *PermissionError) Is(target error) bool { return target == fs.ErrPermission }

func busy(format string, args ...any) error {
	return &OperationBusyError{Message: fmt.Sprintf(format, args...)}
}

// ActiveOperation describes a held (or inherited) mutation lock.
type ActiveOperation struct {
	Action            string
	Classes           []string
	PID               int
	StartedAt         int64
	BootID            string
	ProcessStart      string
	CoordinationToken string
}

// AsJSON mirrors ActiveOperation.as_json.
func (a ActiveOperation) AsJSON() map[string]any {
	return map[string]any{
		"action": a.Action, "classes": append([]string{}, a.Classes...), "pid": a.PID,
		"startedAt": a.StartedAt, "bootId": a.BootID, "processStart": a.ProcessStart,
	}
}

// OperationReservation is an admission-check receipt.
type OperationReservation struct {
	Action  string
	Classes []string
	Token   string
}

// AsJSON mirrors OperationReservation.as_json.
func (r OperationReservation) AsJSON() map[string]any {
	return map[string]any{"action": r.Action, "classes": append([]string{}, r.Classes...), "token": r.Token}
}

func validateClass(name string) (string, error) {
	if _, ok := knownClasses[name]; !ok {
		return "", &ValueError{Message: "Unknown appliance operation class: " + name}
	}
	return name, nil
}

// NormalizeClasses validates, deduplicates and sorts operation classes.
func NormalizeClasses(classes []string) ([]string, error) {
	seen := map[string]struct{}{}
	for _, name := range classes {
		if _, err := validateClass(name); err != nil {
			return nil, err
		}
		seen[name] = struct{}{}
	}
	if len(seen) == 0 {
		return nil, &ValueError{Message: "At least one operation class is required"}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

// EnsureRoot validates (and, only when unprivileged tests allow it, creates)
// the tmpfiles-owned lock directory without broadening it.
func EnsureRoot() error {
	root := OperationRoot
	info, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		if os.Geteuid() != 0 {
			if os.Getenv("NAS_STATE_ALLOW_UNPRIVILEGED") != "1" {
				return &PermissionError{Message: fmt.Sprintf("NAS operation root is missing: %s; repair systemd-tmpfiles policy as root", root)}
			}
			if err := os.MkdirAll(root, 0o770); err != nil { // #nosec G301 -- nas-operations members share this lock directory
				return err
			}
			return os.Chmod(root, os.ModeSetgid|0o770) // #nosec G302 -- preserve the shared operations group
		}
		group, lookupErr := user.LookupGroup("nas-operations")
		if lookupErr != nil {
			return errors.New("Required nas-operations group is unavailable")
		}
		gid, convErr := strconv.Atoi(group.Gid)
		if convErr != nil {
			return errors.New("Required nas-operations group is unavailable")
		}
		if err := os.MkdirAll(root, 0o770); err != nil { // #nosec G301 -- nas-operations members share this lock directory
			return err
		}
		if err := os.Chown(root, 0, gid); err != nil {
			return err
		}
		if err := os.Chmod(root, os.ModeSetgid|0o770); err != nil { // #nosec G302 -- preserve the shared operations group
			return err
		}
		if info, err = os.Lstat(root); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("NAS operation root is not a trusted directory: %s", root)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return fmt.Errorf("NAS operation root grants access to other users: %s", root)
	}
	if unix.Access(root, unix.R_OK|unix.W_OK|unix.X_OK) != nil {
		return &PermissionError{Message: fmt.Sprintf("NAS operation root is not accessible to this operator: %s", root)}
	}
	return nil
}

func openLock() (*os.File, error) {
	if err := EnsureRoot(); err != nil {
		return nil, err
	}
	path := filepath.Join(OperationRoot, LockPathName)
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o660) // #nosec G304 G302 -- fixed basename under the validated shared operations directory
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		switch {
		case !info.Mode().IsRegular():
			err = fmt.Errorf("NAS operation lock is not a regular file: %s", path)
		case info.Mode().Perm()&0o007 != 0:
			err = fmt.Errorf("NAS operation lock grants access to other users: %s", path)
		case os.Geteuid() == 0 || statUID(info) == os.Geteuid():
			err = file.Chmod(0o660)
		}
	}
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func statUID(info fs.FileInfo) int {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

// tryLock is replaceable so tests can interleave an owner handoff.
// It is a named reference rather than a function literal because the
// Gobra frontend crashes on function literals in package-level initializers.
var tryLock = flock

func flock(file *os.File, blocking bool) error {
	flags := syscall.LOCK_EX
	if !blocking {
		flags |= syscall.LOCK_NB
	}
	for {
		err := syscall.Flock(int(file.Fd()), flags)
		if err != syscall.EINTR {
			return err
		}
	}
}

func isWouldBlock(err error) bool { return errors.Is(err, syscall.EWOULDBLOCK) }

func unlock(file *os.File) { _ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN) }

// readMetadata returns the lock owner record, or nil when it is absent or unreadable.
func readMetadata(file *os.File) map[string]any {
	buffer := make([]byte, metadataReadLimit)
	n, err := file.ReadAt(buffer, 0)
	if err != nil && err != io.EOF {
		return nil
	}
	raw := buffer[:n]
	if !utf8.Valid(raw) || strings.TrimSpace(string(raw)) == "" {
		return nil
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return nil
	}
	object, _ := value.(map[string]any)
	return object
}

type ownerRecord struct {
	Action  string   `json:"action"`
	Classes []string `json:"classes"`
	PID     int      `json:"pid"`
	Token   string   `json:"token"`
}

// Metadata renders the owner record written to the lock file.
func Metadata(token, action string, classes []string, pid int) string {
	raw, _ := json.Marshal(ownerRecord{Action: action, Classes: classes, PID: pid, Token: token})
	return string(raw) + "\n"
}

func bootID() string {
	raw, err := os.ReadFile(bootIDPath)
	if err != nil {
		return "unavailable"
	}
	if id := strings.TrimSpace(string(raw)); id != "" {
		return id
	}
	return "unavailable"
}

func classesCover(held, requested []string) bool {
	members := map[string]struct{}{}
	for _, name := range held {
		members[name] = struct{}{}
	}
	if _, ok := members["appliance"]; ok {
		return true
	}
	for _, name := range requested {
		if _, ok := members[name]; !ok {
			return false
		}
	}
	return true
}

func tokenValid(token string) bool {
	if len(token) != 32 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func newToken() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// ValidateCoordinationToken verifies that the appliance flock is live and owned by token.
func ValidateCoordinationToken(token string, classes []string) error {
	if !tokenValid(token) {
		return busy("The parent operation coordination token is malformed")
	}
	requested, err := NormalizeClasses(classes)
	if err != nil {
		return err
	}
	file, err := openLock()
	if err != nil {
		return err
	}
	defer file.Close()
	if err := tryLock(file, false); err == nil {
		unlock(file)
		return busy("The parent operation no longer owns the appliance mutation lock")
	} else if !isWouldBlock(err) {
		return err
	}
	value := readMetadata(file)
	if value == nil || value["token"] != token {
		return busy("The appliance mutation lock is owned by a different operation")
	}
	held, ok := stringList(value["classes"])
	if !ok || !classesCover(held, requested) {
		return busy("The parent operation does not cover the requested mutation class")
	}
	return nil
}

func stringList(value any) ([]string, bool) {
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

var (
	tokenMu      sync.Mutex
	currentToken string
)

// CurrentCoordinationToken returns the token held in-process or inherited via the environment.
func CurrentCoordinationToken() (string, error) {
	tokenMu.Lock()
	token := currentToken
	tokenMu.Unlock()
	if token != "" {
		return token, nil
	}
	if token, ok := os.LookupEnv(CoordinationTokenEnv); ok && token != "" {
		return token, nil
	}
	return "", errors.New("No active NAS operation coordination token is available")
}

// ReserveOperation checks that the global mutation lock is currently available.
// The returned token is only a request identifier and carries no reservation state.
func ReserveOperation(action string, classes []string) (OperationReservation, error) {
	normalized, err := NormalizeClasses(classes)
	if err != nil {
		return OperationReservation{}, err
	}
	file, err := openLock()
	if err != nil {
		return OperationReservation{}, err
	}
	err = tryLock(file, false)
	if err == nil {
		unlock(file)
	}
	_ = file.Close()
	if err != nil {
		if isWouldBlock(err) {
			return OperationReservation{}, busy("Another privileged operation conflicts with %s", action)
		}
		return OperationReservation{}, err
	}
	token, err := newToken()
	if err != nil {
		return OperationReservation{}, err
	}
	return OperationReservation{Action: action, Classes: normalized, Token: token}, nil
}

// CancelReservation validates the request token; reservations hold no state.
func CancelReservation(token string) error {
	if !tokenValid(token) {
		return &ValueError{Message: "Invalid operation request token"}
	}
	return nil
}

// Options controls Acquire.
type Options struct {
	Blocking bool
}

// Operation is a held lock. Release is idempotent.
type Operation struct {
	Active ActiveOperation

	file        *os.File
	published   bool
	previousEnv string
	hadEnv      bool
	released    bool
}

// Acquire holds the one appliance mutation lock until Release. When the
// coordination token is inherited from a parent, the parent is validated and
// no lock is taken.
func Acquire(action string, classes []string, options Options) (*Operation, error) {
	normalized, err := NormalizeClasses(classes)
	if err != nil {
		return nil, err
	}
	if inherited := os.Getenv(CoordinationTokenEnv); inherited != "" {
		if err := ValidateCoordinationToken(inherited, normalized); err != nil {
			return nil, err
		}
		now := time.Now().Unix()
		return &Operation{
			Active: ActiveOperation{action, normalized, os.Getpid(), now, bootID(), strconv.FormatInt(now, 10), inherited},
		}, nil
	}
	file, err := openLock()
	if err != nil {
		return nil, err
	}
	if err := tryLock(file, options.Blocking); err != nil {
		_ = file.Close()
		if isWouldBlock(err) {
			return nil, busy("Another privileged operation conflicts with %s", action)
		}
		return nil, err
	}
	token, err := newToken()
	if err == nil {
		err = file.Truncate(0)
	}
	if err == nil {
		_, err = file.WriteAt([]byte(Metadata(token, action, normalized, os.Getpid())), 0)
	}
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		unlock(file)
		_ = file.Close()
		return nil, err
	}
	started := time.Now().Unix()
	operation := &Operation{
		Active:    ActiveOperation{action, normalized, os.Getpid(), started, bootID(), strconv.FormatInt(started, 10), token},
		file:      file,
		published: true,
	}
	tokenMu.Lock()
	currentToken = token
	tokenMu.Unlock()
	operation.previousEnv, operation.hadEnv = os.LookupEnv(CoordinationTokenEnv)
	_ = os.Setenv(CoordinationTokenEnv, token)
	return operation, nil
}

// Release clears the owner record and drops the lock.
func (o *Operation) Release() {
	if o.released {
		return
	}
	o.released = true
	if !o.published {
		return
	}
	if o.hadEnv {
		_ = os.Setenv(CoordinationTokenEnv, o.previousEnv)
	} else {
		_ = os.Unsetenv(CoordinationTokenEnv)
	}
	tokenMu.Lock()
	currentToken = ""
	tokenMu.Unlock()
	_ = o.file.Truncate(0)
	unlock(o.file)
	_ = o.file.Close()
}

// WithOperation runs fn while holding the lock (Python acquire_operation context manager).
func WithOperation(action string, classes []string, options Options, fn func(ActiveOperation) error) error {
	operation, err := Acquire(action, classes, options)
	if err != nil {
		return err
	}
	defer operation.Release()
	return fn(operation.Active)
}

// ActiveInfo is one entry of State.Active.
type ActiveInfo struct {
	Action     any
	Classes    []string
	PID        any
	Diagnostic string
}

// State is an advisory snapshot of the single kernel flock.
type State struct {
	BusyClasses []string
	Active      []ActiveInfo
}

// AsJSON mirrors the dict returned by operation_state.
func (s State) AsJSON() map[string]any {
	active := make([]any, 0, len(s.Active))
	for _, info := range s.Active {
		entry := map[string]any{"action": info.Action, "classes": append([]string{}, info.Classes...), "pid": info.PID}
		if info.Diagnostic != "" {
			entry["diagnostic"] = info.Diagnostic
		}
		active = append(active, entry)
	}
	return map[string]any{
		"busyClasses":       append([]string{}, s.BusyClasses...),
		"active":            active,
		"reservations":      []any{},
		"snapshotSemantics": "advisory-single-kernel-flock",
	}
}

// OperationState returns an advisory snapshot of the lock.
func OperationState() (State, error) {
	file, err := openLock()
	if err != nil {
		return State{}, err
	}
	defer file.Close()
	value := readMetadata(file)
	state := State{BusyClasses: []string{}, Active: []ActiveInfo{}}
	if err := tryLock(file, false); err != nil {
		if !isWouldBlock(err) {
			return State{}, err
		}
		var classes []string
		if raw, ok := value["classes"].([]any); ok {
			for _, item := range raw {
				if text, ok := item.(string); ok {
					classes = append(classes, text)
				}
			}
		}
		if value != nil && len(classes) > 0 {
			state.BusyClasses = append([]string{}, classes...)
			sort.Strings(state.BusyClasses)
			var action any = "operation"
			if v, ok := value["action"]; ok {
				action = v
			}
			state.Active = []ActiveInfo{{Action: action, Classes: state.BusyClasses, PID: value["pid"]}}
		} else {
			state.Active = []ActiveInfo{{
				Action: "unknown", Classes: []string{},
				Diagnostic: "operation lock is held but its metadata is missing or unreadable",
			}}
		}
		return state, nil
	}
	unlock(file)
	return state, nil
}
