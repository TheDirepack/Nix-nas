package nassetup

import (
	"bytes"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
)

// managedServicesStatus returns the Managed Services V2 status catalog.
func (s *Setup) managedServicesStatus(noninteractive bool) (serviceCatalog, error) {
	runner := s.runRoot
	if noninteractive {
		runner = s.runRootNoninteractive
	}
	completed, err := runner([]string{s.Cfg.ManagedServicesControl, "status"}, RunOpts{NoCheck: true})
	if err != nil {
		return serviceCatalog{}, err
	}
	if completed.ReturnCode != 0 {
		detail := strings.TrimSpace(completed.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(completed.Stdout)
		}
		if detail == "" {
			detail = "exit status " + strconv.Itoa(completed.ReturnCode)
		}
		return serviceCatalog{}, setupErrorf("Managed Services V2 status failed: %s", detail)
	}
	var catalog struct {
		Services *[]catalogService `json:"services"`
	}
	if err := decodeLenient([]byte(completed.Stdout), &catalog); err != nil {
		return serviceCatalog{}, setupErrorf("Managed Services V2 status returned invalid JSON")
	}
	if catalog.Services == nil {
		return serviceCatalog{}, setupErrorf("Managed Services V2 status has no service catalog")
	}
	return serviceCatalog{*catalog.Services}, nil
}

func (c serviceCatalog) byID() map[string]catalogService {
	rows := map[string]catalogService{}
	for _, row := range c.Services {
		rows[row.ID] = row
	}
	return rows
}

// validateServiceRequest checks the requested lifecycle modes against the
// V2 service catalog.
func (s *Setup) validateServiceRequest(services map[string]string) error {
	if len(services) == 0 {
		return nil
	}
	catalog, err := s.managedServicesStatus(false)
	if err != nil {
		return err
	}
	byID := catalog.byID()
	ids := make([]string, 0, len(services))
	for id := range services {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var unknown []string
	for _, id := range ids {
		if _, ok := byID[id]; !ok {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		return setupErrorf("Unknown configured Managed Services V2 service(s): %s", strings.Join(unknown, ", "))
	}
	for _, id := range ids {
		mode, row := services[id], byID[id]
		permitted := false
		for _, allowed := range row.AllowedModes {
			permitted = permitted || allowed == mode
		}
		if !permitted {
			return setupErrorf("Managed Services V2 service %s does not permit mode %s", id, mode)
		}
		if mode != "off" && !row.Available {
			return setupErrorf("Managed Services V2 service %s is unavailable on this host", id)
		}
	}
	return nil
}

func (s *Setup) servicePolicyReady(services map[string]string) bool {
	catalog, err := s.managedServicesStatus(true)
	if err != nil {
		return false
	}
	byID := catalog.byID()
	for id, mode := range services {
		if byID[id].RequestedMode != mode {
			return false
		}
	}
	return true
}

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

func (s *Setup) preflightReady() bool {
	completed, err := s.run([]string{"nas-preflight"}, RunOpts{Env: InstalledPreflightEnv, NoCheck: true})
	return err == nil && completed.ReturnCode == 0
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

func shareAccountsOfConfig(config *setupconfig.Config) ([]shareAccount, error) {
	plan := &accountPlan{}
	for _, account := range config.Accounts {
		item, err := planFromConfig(account)
		if err != nil {
			return nil, err
		}
		plan.Accounts = append(plan.Accounts, item)
	}
	return shareAccountsOf(plan), nil
}

// setupAuthorityHealth checks every authority a completed setup depends on;
// runtime authorities are deferred until the runtime secrets are active.
func (s *Setup) setupAuthorityHealth(config *setupconfig.Config) (authorityHealth, error) {
	pool, err := s.poolExists(defaultProbe)
	if err != nil {
		return authorityHealth{}, err
	}
	dataset, err := s.datasetExists(defaultProbe)
	if err != nil {
		return authorityHealth{}, err
	}
	shares, err := shareAccountsOfConfig(config)
	if err != nil {
		return authorityHealth{}, err
	}
	checks := authorityChecks{
		KeepassDatabase: s.keepassDatabaseReady(), Pool: pool, Dataset: dataset, Shares: s.shareDirectoriesReady(shares),
	}
	ok := checks.KeepassDatabase && pool && dataset && checks.Shares
	if s.runtimeSecretsReady() {
		identity := s.identityCommandReady([]string{"nas-identity-sync", "status"})
		services := s.servicePolicyReady(config.Services)
		checks.Identity, checks.ManagedServices = &identity, &services
		ok = ok && identity && services
	}
	return authorityHealth{OK: ok, Checks: checks}, nil
}
