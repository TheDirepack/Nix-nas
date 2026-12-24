package nassetup

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"strings"
)

func (s *Setup) keepassDatabaseReady() bool {
	info, err := os.Lstat(s.Cfg.KeepassDatabase)
	return err == nil && info.Mode().IsRegular()
}

func (s *Setup) setupIdentityStackReady() bool {
	if !s.runtimeSecretsReady() {
		return false
	}
	for _, unit := range []string{"authentik.service", "authentik-worker.service", "caddy.service"} {
		active, err := s.runRootNoninteractive([]string{"systemctl", "is-active", "--quiet", unit}, RunOpts{NoCheck: true})
		if err != nil || active.ReturnCode != 0 {
			return false
		}
	}
	return true
}

// identityCommandReady requires a JSON object reply without an error member.
func (s *Setup) identityCommandReady(command []string) bool {
	completed, err := s.runRootNoninteractive(command, RunOpts{NoCheck: true})
	if err != nil || completed.ReturnCode != 0 {
		return false
	}
	var fields map[string]json.RawMessage
	if decodeLenient([]byte(completed.Stdout), &fields) != nil || fields == nil {
		return false
	}
	_, hasError := fields["error"]
	return !hasError
}

func sameJSON(a, b json.RawMessage) bool {
	var left, right bytes.Buffer
	return json.Compact(&left, a) == nil && json.Compact(&right, b) == nil && left.String() == right.String()
}

func sortedGroups(groups []Group) []string {
	out := make([]string, len(groups))
	for i, group := range groups {
		out[i] = group.String()
	}
	sort.Strings(out)
	return out
}

// accountPlanReady compares each planned account with the exported Authentik state.
func (s *Setup) accountPlanReady(plan *accountPlan) bool {
	for _, desired := range plan.Accounts {
		completed, err := s.runRootNoninteractive([]string{"nas-identity-sync", "export-account", desired.Username.String()}, RunOpts{NoCheck: true})
		if err != nil || completed.ReturnCode != 0 {
			return false
		}
		var current exportedAccount
		if decodeLenient([]byte(completed.Stdout), &current) != nil {
			return false
		}
		if current.Username != desired.Username.String() || current.Name != desired.Name ||
			current.Email != desired.Email || current.Active != desired.Active {
			return false
		}
		have, want := sortedGroups(current.Groups), sortedGroups(desired.Groups)
		if strings.Join(have, "\x00") != strings.Join(want, "\x00") {
			return false
		}
		for key, value := range desired.Attributes {
			if !sameJSON(current.Attributes[key], value) {
				return false
			}
		}
	}
	return true
}

func (s *Setup) verificationReady() bool {
	check, err := s.runRootNoninteractive([]string{"nas-zfs-mount-check"}, RunOpts{NoCheck: true})
	return err == nil && check.ReturnCode == 0 && s.identityCommandReady([]string{"nas-identity-sync", "status"})
}

// readState decodes the persisted completion report strictly.
func (s *Setup) readState() (setupReport, error) {
	raw, err := os.ReadFile(s.Cfg.StatePath)
	if err != nil {
		return setupReport{}, err
	}
	var report setupReport
	return report, decodeStrict(raw, &report)
}

// setupStateMatches compares the persisted report with report on every
// field except the timestamps that change on each resume attempt.
func (s *Setup) setupStateMatches(report setupReport) bool {
	current, err := s.readState()
	if err != nil {
		return false
	}
	left, errLeft := json.Marshal(current.stable())
	right, errRight := json.Marshal(report.stable())
	return errLeft == nil && errRight == nil && bytes.Equal(left, right)
}
