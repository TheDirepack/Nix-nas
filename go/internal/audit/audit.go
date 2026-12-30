// Package audit keeps the record of who changed the appliance, and when. Each
// month has a file with one JSON object per line. The programs only add lines;
// systemd-tmpfiles removes the files of old months.
package audit

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplockrule"
)

const (
	directory = "/var/lib/nas-audit"
	// SignIns holds one file for each administrator session that
	// nas-cockpit-gate confirmed: its name is the ID of the session, and its
	// content the user.
	SignIns = "/run/nas-cockpit-gate"
	// SignInEnv carries the ID of the session behind a request of the page.
	SignInEnv = "NAS_COCKPIT_SIGN_IN"
	// recordedEnv tells the operations of a request that the request is
	// already in the record.
	recordedEnv = "NAS_AUDIT_RECORDED"
	cockpitUnit = "nas-cockpit-sso.service"
	maxTarget   = 300
	// maxMonthBytes is far above what a month of changes needs.
	maxMonthBytes = 64 * 1024 * 1024
)

// The ways to a change. A unit has its own name.
const (
	ViaCockpit = "cockpit"
	ViaAccount = "account"
	ViaUnlock  = "unlock"
)

// Outcome says how a change ended.
type Outcome string

const (
	Done   Outcome = "done"
	Failed Outcome = "failed"
	// Started belongs to work that goes on in a unit of its own.
	Started Outcome = "started"
	// Unknown belongs to a failure after a part of the change.
	Unknown Outcome = "unknown"
	// Refused and Waiting belong to calls of an agent that did not run: it has
	// no right to it, or a person has to approve it first.
	Refused Outcome = "refused"
	Waiting Outcome = "waiting"
)

// Of returns the outcome of work that ended with err.
func Of(err error) Outcome {
	if err != nil {
		return Failed
	}
	return Done
}

// Actor is who asked for a change.
type Actor struct {
	// Users are names of Authentik, or of a Unix account when Via is account.
	// Several administrators share one root session of Cockpit, so a command in
	// its terminal can be from any of them.
	Users []string `json:"users,omitempty"`
	Via   string   `json:"via,omitempty"`
}

// Event is one change. The end of a change is a second line with the same ID,
// which has only an outcome.
type Event struct {
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	Actor
	Action string `json:"action,omitempty"`
	Target string `json:"target,omitempty"`
	// Outcome is empty while a change runs, and after its process was killed.
	Outcome Outcome `json:"outcome,omitempty"`
}

// Replaced in tests.
var (
	loginUIDPath = "/proc/self/loginuid"
	cgroupPath   = "/proc/self/cgroup"
	signIns      = SignIns
	now          = time.Now
)

// root returns the directory of the record, or "" for a process that may not
// write it: an unprivileged command changes nothing of the appliance.
func root() string {
	testMode := os.Getenv("NAS_STATE_ALLOW_UNPRIVILEGED") == "1"
	if value := os.Getenv("NAS_AUDIT_ROOT"); value != "" && oplockrule.OverrideAllowed(os.Geteuid(), testMode) {
		return value
	}
	if os.Geteuid() != 0 {
		return ""
	}
	return directory
}

// Entry is a recorded change that still runs. A nil Entry records nothing.
type Entry struct{ id string }

func newID() string {
	return strconv.FormatInt(now().UnixNano(), 36) + "-" + strconv.Itoa(os.Getpid())
}

// Begin records a change before it starts. A record that cannot be written does
// not stop the change: a full disk must not keep the NAS locked.
func Begin(actor Actor, action, target string) *Entry {
	return Record(actor, action, target, "")
}

// Record records a change that has ended.
func Record(actor Actor, action, target string, outcome Outcome) *Entry {
	entry := &Entry{id: newID()}
	if len(target) > maxTarget {
		target = strings.ToValidUTF8(target[:maxTarget], "") + "…"
	}
	entry.write(Event{Actor: actor, Action: action, Target: target, Outcome: outcome})
	return entry
}

// Note records a change that this process made.
func Note(action, target string) {
	actor, _ := caller()
	Record(actor, action, target, Done)
}

// End records how the change ended.
func (e *Entry) End(outcome Outcome) {
	if e != nil {
		e.write(Event{Outcome: outcome})
	}
}

func (e *Entry) write(event Event) {
	directory := root()
	if directory == "" {
		return
	}
	event.ID, event.Time = e.id, now().UTC().Truncate(time.Millisecond)
	line, err := json.Marshal(event)
	if err == nil {
		err = appendTo(filepath.Join(directory, event.Time.Format(monthFormat)+suffix), append(line, '\n'))
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: the change is not in the audit log: %v\n", err)
	}
}

// appendTo adds whole lines with one write, so that two programs do not mix
// their lines.
func appendTo(path string, lines []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- a month below the directory of the record
	if err != nil {
		return err
	}
	_, err = file.Write(lines)
	return errors.Join(err, file.Sync(), file.Close())
}

// Request records a request of the Cockpit page. Operations that it starts in
// this process or in a child are then not recorded again.
func Request(action, target string) *Entry {
	actor := Actor{Via: ViaCockpit}
	if id := os.Getenv(SignInEnv); inputrule.Exact(id, inputrule.LowerHex, 32) {
		if name, err := os.ReadFile(filepath.Join(signIns, id)); err == nil { // #nosec G304 G703 -- the ID is 32 hexadecimal digits
			actor.Users = []string{string(name)}
		}
	}
	if actor.Users == nil {
		actor, _ = caller()
	}
	OwnRecords()
	return Begin(actor, action, target)
}

// ViaAgent is the way of the changes that an agent makes for a person.
func ViaAgent(agent string) string { return "agent " + agent }

// OwnRecords is for a server that records its requests itself. The operations
// that it starts are then not recorded again.
func OwnRecords() { _ = os.Setenv(recordedEnv, "1") }

// Operation records an operation that a person started, or one that counts
// also when a unit started it.
func Operation(action, target string, onlyReads, required bool) *Entry {
	actor, origin := caller()
	if !oplockrule.MustRecord(origin, os.Getenv(recordedEnv) != "", onlyReads, required) {
		return nil
	}
	return Begin(actor, action, target)
}

// caller finds out who runs this process. The login UID stays the same across
// sudo.
func caller() (Actor, oplockrule.Origin) {
	login := uint64(oplockrule.NoLogin)
	if raw, err := os.ReadFile(loginUIDPath); err == nil {
		if value, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32); err == nil {
			login = value
		}
	}
	unit := ownUnit()
	origin := oplockrule.OriginOf(uint32(login), unit == cockpitUnit) // #nosec G115 -- parsed as 32 bits
	switch origin {
	case oplockrule.OriginAccount:
		name := strconv.FormatUint(login, 10)
		if account, err := user.LookupId(name); err == nil {
			name = account.Username
		}
		return Actor{Users: []string{name}, Via: ViaAccount}, origin
	case oplockrule.OriginCockpit:
		return Actor{Users: signedIn(), Via: ViaCockpit}, origin
	case oplockrule.OriginUnit:
	}
	return Actor{Via: unit}, origin
}

func ownUnit() string {
	raw, err := os.ReadFile(cgroupPath)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), "/")
	slices.Reverse(parts)
	for _, part := range parts {
		if strings.HasSuffix(part, ".service") {
			return part
		}
	}
	return ""
}

// signedIn lists the users who have a session of Cockpit now.
func signedIn() []string {
	entries, _ := os.ReadDir(signIns)
	var users []string
	for _, entry := range entries {
		if name, err := os.ReadFile(filepath.Join(signIns, entry.Name())); err == nil && inputrule.Exact(entry.Name(), inputrule.LowerHex, 32) { // #nosec G304 -- a name from the directory itself
			users = append(users, string(name))
		}
	}
	slices.Sort(users)
	return slices.Compact(users)
}

// History is what the page shows.
type History struct {
	Events []Event `json:"events"`
	// Damaged counts the lines that are no event.
	Damaged int `json:"damaged"`
}

// Read returns the newest changes, the newest first.
func Read(limit int) (History, error) { return read(root(), limit) }

func read(directory string, limit int) (History, error) {
	months, err := months(directory)
	if err != nil {
		return History{}, err
	}
	slices.Reverse(months)
	result, found, outcomes := History{Events: []Event{}}, 0, map[string]Outcome{}
	for _, month := range months {
		lines, err := readLines(filepath.Join(directory, month))
		if err != nil {
			return History{}, err
		}
		for _, line := range slices.Backward(lines) {
			var event Event
			if json.Unmarshal([]byte(line), &event) != nil || event.ID == "" {
				result.Damaged++
				continue
			}
			if event.Action == "" {
				outcomes[event.ID] = event.Outcome
				continue
			}
			event.Outcome = cmp.Or(event.Outcome, outcomes[event.ID])
			result.Events = append(result.Events, event)
			found++
		}
		if found >= limit {
			break
		}
	}
	slices.SortStableFunc(result.Events, func(a, b Event) int { return b.Time.Compare(a.Time) })
	result.Events = result.Events[:min(limit, len(result.Events))]
	return result, nil
}

const (
	monthFormat = "2006-01"
	suffix      = ".jsonl"
)

func isMonth(name string) bool {
	month, ok := strings.CutSuffix(name, suffix)
	_, err := time.Parse(monthFormat, month)
	return ok && err == nil
}

// months lists the files of the record, the oldest first.
func months(directory string) ([]string, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !isMonth(entry.Name()) || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("the audit log holds a foreign file: %s", filepath.Join(directory, entry.Name()))
		}
		names = append(names, entry.Name())
	}
	return names, nil
}

func readLines(path string) ([]string, error) {
	raw, err := nascommon.ReadFileLimit(path, maxMonthBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(nil, len(raw)+1)
	for scanner.Scan() {
		if scanner.Text() != "" {
			lines = append(lines, scanner.Text())
		}
	}
	return lines, scanner.Err()
}

// missing returns the lines of saved that live does not have, by month.
func missing(live, saved string) (map[string][]string, error) {
	names, err := months(saved)
	if err != nil {
		return nil, err
	}
	result := map[string][]string{}
	for _, name := range names {
		have, err := readLines(filepath.Join(live, name))
		if err != nil {
			return nil, err
		}
		known := make(map[string]bool, len(have))
		for _, line := range have {
			known[line] = true
		}
		lines, err := readLines(filepath.Join(saved, name))
		if err != nil {
			return nil, err
		}
		for _, line := range lines {
			if !known[line] {
				result[name] = append(result[name], line)
			}
		}
	}
	return result, nil
}

// Holds reports whether live has every line of saved.
func Holds(live, saved string) (bool, error) {
	lines, err := missing(live, saved)
	return len(lines) == 0, err
}

// Merge adds the lines of saved that live does not have. A state restore uses
// it, so going back to an older state never shortens the record.
func Merge(live, saved string) error {
	lines, err := missing(live, saved)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(live, 0o700); err != nil {
		return err
	}
	for name, added := range lines {
		if err := appendTo(filepath.Join(live, name), []byte(strings.Join(added, "\n")+"\n")); err != nil {
			return err
		}
	}
	return nil
}
