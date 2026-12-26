package osupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/osupdaterule"
)

type blocker struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type probeStatus struct {
	Configured bool    `json:"configured"`
	Valid      *bool   `json:"valid"`
	Error      *string `json:"error"`
}

// statusDocument is what Cockpit reads.
type statusDocument struct {
	ConfigurationDir string      `json:"configurationDir"`
	Git              bool        `json:"git"`
	Revision         string      `json:"revision"`
	Branch           string      `json:"branch"`
	Upstream         *string     `json:"upstream"`
	Ahead            *int        `json:"ahead"`
	Behind           *int        `json:"behind"`
	FetchedAt        *int64      `json:"fetchedAt"`
	Dirty            *bool       `json:"dirty"`
	CurrentSystem    string      `json:"currentSystem"`
	ExternalProbe    probeStatus `json:"externalProbe"`
	AuthorVerified   bool        `json:"authorVerified"`
	ApplyBlockers    []blocker   `json:"applyBlockers"`
	ManualRecovery   *Pending    `json:"manualRecovery,omitempty"`
	// WaitsForAnswer is when an update returns to the previous system, unless an
	// administrator keeps the new one.
	WaitsForAnswer *time.Time `json:"waitsForAnswer,omitempty"`
}

// Running reports whether nas-update holds the lock of the appliance.
func Running(state oplock.State) bool {
	for _, active := range state.Active {
		if active.Action == lockAction {
			return true
		}
	}
	return false
}

func (u *updater) status() error {
	if err := requireCommands("git"); err != nil {
		return err
	}
	document, err := u.describeCheckout()
	if err != nil {
		return err
	}
	document.CurrentSystem = resolve(u.CurrentSystem)
	document.AuthorVerified = u.allowedSigners != ""
	document.ApplyBlockers = []blocker{}
	block := func(code, message string) {
		document.ApplyBlockers = append(document.ApplyBlockers, blocker{code, message})
	}
	if waiting, err := u.question(); err == nil {
		document.WaitsForAnswer = &waiting.Until
	}
	if u.probe != "" {
		_, err := probeCommand(u.probe)
		valid := err == nil
		document.ExternalProbe = probeStatus{Configured: true, Valid: &valid}
		if err != nil {
			message := err.Error()
			document.ExternalProbe.Error = &message
			block("external-probe-invalid", "The configured independent management probe is invalid: "+message)
		}
	}
	u.runtimeBlocker(block)

	operations, err := oplock.OperationState()
	if err != nil {
		return err
	}
	if !Running(operations) {
		left, err := open(u.Paths)
		switch {
		case err != nil:
			document.ManualRecovery = &Pending{Status: "manual-recovery-required", Reason: err.Error()}
			block("update-recovery-required", err.Error())
		case left != nil && left.Reason != "":
			document.ManualRecovery = &left.Pending
			if !osupdaterule.Admits(left.left) {
				block("update-recovery-required", left.Reason)
			}
		}
	}
	if u.opts.json {
		encoded, err := nascommon.MarshalIndentJSON(document)
		if err == nil {
			_, err = u.stdout.Write(encoded)
		}
		return err
	}
	u.printStatus(document)
	return nil
}

// runtimeBlocker reports the first starttime state that apply would refuse. It
// neither runs the probe nor contacts an application.
func (u *updater) runtimeBlocker(block func(code, message string)) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		block("runtime-state-unavailable", "systemctl is unavailable, so protected-service state cannot be inspected.")
		return
	}
	if !u.unitActive(protectedTarget) {
		block("protected-services-stopped", "Protected services are stopped. Unlock KeePassXC and activate secrets before applying an update.")
		return
	}
	if err := u.settled(); err != nil {
		block("managed-services-reconciling", err.Error())
		return
	}
	if _, err := u.expectedUnits(); err != nil {
		block("applications-unknown", err.Error())
	}
}

func (u *updater) describeCheckout() (statusDocument, error) {
	document := statusDocument{Revision: "unknown", Branch: "unknown"}
	checkout, err := u.openCheckout()
	if err != nil {
		return document, err
	}
	document.ConfigurationDir = checkout.directory
	if checkout.top == "" {
		return document, nil
	}
	document.Git = true
	if revision, err := u.askGit("rev-parse", "--short=12", "HEAD"); err == nil {
		document.Revision = revision
	}
	if branch, err := u.askGit("branch", "--show-current"); err == nil {
		document.Branch = branch
		if branch == "" {
			document.Branch = "detached"
		}
	}
	dirty, err := u.dirty()
	if err != nil {
		return document, err
	}
	document.Dirty = &dirty
	upstream := u.upstream()
	if upstream == "" {
		return document, nil
	}
	document.Upstream = &upstream
	if counts, err := u.askGit("rev-list", "--left-right", "--count", "HEAD..."+upstream); err == nil {
		if fields := strings.Fields(counts); len(fields) == 2 {
			ahead, aheadErr := strconv.Atoi(fields[0])
			behind, behindErr := strconv.Atoi(fields[1])
			if aheadErr == nil && behindErr == nil {
				document.Ahead, document.Behind = &ahead, &behind
			}
		}
	}
	// Without a fetch the numbers above describe the last known upstream.
	if directory, err := u.askGit("rev-parse", "--absolute-git-dir"); err == nil {
		if info, err := os.Stat(filepath.Join(directory, "FETCH_HEAD")); err == nil {
			fetched := info.ModTime().Unix()
			document.FetchedAt = &fetched
		}
	}
	return document, nil
}

func (u *updater) printStatus(document statusDocument) {
	probe := "not configured; an administrator confirms each update"
	if document.ExternalProbe.Configured {
		probe = "configured"
		if document.ExternalProbe.Error != nil {
			probe = "invalid: " + *document.ExternalProbe.Error
		}
	}
	apply := "no known blockers"
	if len(document.ApplyBlockers) > 0 {
		messages := []string{}
		for _, blocker := range document.ApplyBlockers {
			messages = append(messages, blocker.Message)
		}
		apply = "unavailable: " + strings.Join(messages, " ")
	}
	upstream, dirty := "none", "null"
	if document.Upstream != nil {
		upstream = *document.Upstream
	}
	if document.Dirty != nil {
		dirty = strconv.FormatBool(*document.Dirty)
	}
	if document.ManualRecovery != nil {
		u.say("An earlier update did not finish. %s", document.ManualRecovery.Reason)
	}
	u.say("Configuration: %s\nRevision: %s\nBranch: %s\nUpstream: %s\nDirty: %s\nCurrent system: %s\nExternal probe: %s\nApply: %s",
		document.ConfigurationDir, document.Revision, document.Branch, upstream, dirty, document.CurrentSystem, probe, apply)
}
