package osupdate

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournalrule"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdaterule"
)

const workflow = "os-update"

// Fields of the journal beside those of opjournal.
const (
	fieldCandidate = "candidateSystem"
	fieldSnapshot  = "stateSnapshot"
	fieldDatabase  = "databaseDump"
)

// steps are the names of the steps in the journal, in their order.
var steps = []struct {
	step osupdaterule.Step
	name string
}{
	{osupdaterule.Validate, "validate"}, {osupdaterule.Capture, "capture"}, {osupdaterule.Apply, "apply"},
	{osupdaterule.Verify, "verify"}, {osupdaterule.Persist, "persist"}, {osupdaterule.Confirm, "confirm"},
	{osupdaterule.Rollback, "rollback"},
}

func stepName(step osupdaterule.Step) string { return steps[step].name }

// Pending describes an update that did not end and that an administrator
// should know about. Cockpit shows these fields.
type Pending struct {
	Status          string `json:"status"`
	Reason          string `json:"reason"`
	Step            string `json:"step"`
	CandidateCommit string `json:"candidateCommit,omitempty"`
	CandidateSystem string `json:"candidateSystem,omitempty"`
	OldSystem       string `json:"oldSystem,omitempty"`
	StateSnapshot   string `json:"stateSnapshot,omitempty"`

	left osupdaterule.Leftover
}

// record is a journal that did not end.
type record struct {
	journal *opjournal.OperationJournal
	// last is the last step that started.
	last osupdaterule.Step
	Pending
}

func text(values map[string]any, name string) string {
	value, _ := values[name].(string)
	return value
}

func resolve(link string) string {
	target, err := filepath.EvalSymlinks(link)
	if err != nil {
		return ""
	}
	return target
}

// open reads the journal and compares it with the systems that run now and at
// the next start. It returns nil when no update is open.
func open(paths Paths) (*record, error) {
	// LoadJSON hides why it cannot read; a caller without the right to must know.
	file, err := os.Open(paths.Journal)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = file.Close()
	document, err := opjournal.LoadJSON(paths.Journal)
	if err != nil || document == nil {
		return nil, err
	}
	state := opjournalrule.Parse(text(document, "status"))
	if state == opjournalrule.Complete || state == opjournalrule.Cancelled {
		return nil, nil
	}
	if state == opjournalrule.Unknown || text(document, "workflow") != workflow {
		return nil, fmt.Errorf("%s is not a journal of nas-update", paths.Journal)
	}
	found := &record{journal: opjournal.Attach(paths.Journal, document), last: osupdaterule.Validate}
	for _, step := range steps {
		if found.journal.StepStarted(step.name) {
			found.last = step.step
		}
	}
	metadata, _ := document["metadata"].(map[string]any)
	found.Pending = Pending{
		Status:          "manual-recovery-required",
		Step:            stepName(found.last),
		CandidateCommit: text(metadata, "revision"),
		CandidateSystem: text(document, fieldCandidate),
		OldSystem:       text(metadata, "previousSystem"),
		StateSnapshot:   text(document, fieldSnapshot),
	}
	locate := func(link string) osupdaterule.Place {
		return osupdaterule.Locate(resolve(link), found.CandidateSystem, found.OldSystem, text(metadata, "previousProfile"))
	}
	running, persistent := locate(paths.CurrentSystem), locate(paths.SystemProfile)
	found.left = osupdaterule.Assess(found.last, found.journal.StepComplete(found.Step), running, persistent)
	found.Reason = found.describe(running, persistent)
	return found, nil
}

func (r *record) describe(running, persistent osupdaterule.Place) string {
	interrupted := "The update was interrupted during the step \"" + r.Step + "\". "
	database := ""
	if dump := text(r.journal.Document(), fieldDatabase); dump != "" {
		database = " If Authentik does not start, restore its database of before the update from " + dump + "."
	}
	switch r.left {
	case osupdaterule.Reverted:
		reason := interrupted + "The NAS runs the previous system again, but settings that the new system changed were not restored."
		if r.StateSnapshot != "" {
			reason += " They are in " + r.StateSnapshot + "."
		}
		return reason + database + " Check the NAS, then run nas-update --acknowledge-recovery, or start the next update."
	case osupdaterule.Unconfirmed:
		return interrupted + "The new system runs and is persistent, but did not pass every check. Run the same nas-update command again to check it, or return to the previous system with nixos-rebuild switch --rollback."
	case osupdaterule.Manual:
		const repair = "Check the NAS and repair it, then run nas-update --acknowledge-recovery."
		steps, _ := r.journal.Document()["steps"].(map[string]any)
		rollback, _ := steps[stepName(osupdaterule.Rollback)].(map[string]any)
		if failure := text(rollback, "error"); failure != "" {
			return "Automatic rollback was incomplete: " + failure + "." + database + " " + repair
		}
		if r.last == osupdaterule.Rollback {
			return "The rollback was interrupted." + database + " " + repair
		}
		if running == osupdaterule.Candidate && persistent == osupdaterule.Previous {
			return interrupted + "The new system runs unchecked, but is not persistent. Restart the NAS to return to the previous system."
		}
		return interrupted + "The NAS runs " + placeName(running) + ", and the next start uses " + placeName(persistent) +
			". Return to the previous system with nixos-rebuild switch --rollback, or repair the NAS. Then run nas-update --acknowledge-recovery."
	case osupdaterule.Untouched, osupdaterule.Completed, osupdaterule.Returned:
	}
	return ""
}

func placeName(place osupdaterule.Place) string {
	switch place {
	case osupdaterule.Previous:
		return "the previous system"
	case osupdaterule.Candidate:
		return "the new system"
	case osupdaterule.Elsewhere:
	}
	return "another system"
}

// Unfinished returns the update that waits for an administrator, or nil. The
// caller has made sure that no update is running.
func Unfinished(paths Paths) (*Pending, error) {
	found, err := open(paths)
	if err != nil || found == nil || !osupdaterule.Pending(found.left) {
		return nil, err
	}
	return &found.Pending, nil
}

// close ends the journal of an update that needs nothing more.
func (r *record) close() error {
	if r.left == osupdaterule.Completed || r.left == osupdaterule.Unconfirmed {
		return r.journal.Settle(stepName(osupdaterule.Confirm), nil)
	}
	return r.journal.Cancel()
}

func (u *updater) acknowledge() error {
	u.waitForActivation()
	left, err := open(u.Paths)
	if err != nil {
		return err
	}
	if left == nil {
		u.say("No update waits for recovery.")
		return nil
	}
	if left.Reason != "" {
		u.say("%s", left.Reason)
	}
	if err := left.journal.Cancel(); err != nil {
		return err
	}
	u.say("The update is closed. The NAS runs %s; the next start uses %s.", resolve(u.CurrentSystem), resolve(u.SystemProfile))
	return nil
}
