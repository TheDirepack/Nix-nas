package nasstate

import (
	"encoding/json"
	"os"
	"strings"
	"time"
)

// UnitState is the recorded activity of one systemd unit.
type UnitState struct {
	Unit   string
	Active bool
}

// UnitSnapshot keeps unit order, which fixes stop and recovery order.
type UnitSnapshot []UnitState

func (s UnitSnapshot) get(unit string) bool {
	for _, item := range s {
		if item.Unit == unit {
			return item.Active
		}
	}
	return false
}

func (s UnitSnapshot) units() []string {
	names := make([]string, len(s))
	for index, item := range s {
		names[index] = item.Unit
	}
	return names
}

// AsMap is the journal form of the snapshot.
func (s UnitSnapshot) AsMap() map[string]bool {
	result := make(map[string]bool, len(s))
	for _, item := range s {
		result[item.Unit] = item.Active
	}
	return result
}

func (m *Manager) systemctl(check bool, arguments ...string) (int, error) {
	result, err := m.run(append([]string{"systemctl"}, arguments...), 600*time.Second)
	if err != nil {
		return 0, err
	}
	if check && result.ReturnCode != 0 {
		return result.ReturnCode, stateErrorf("systemctl operation failed: %s", strings.Join(arguments, " "))
	}
	return result.ReturnCode, nil
}

func (m *Manager) unitActive(unit string) (bool, error) {
	code, err := m.systemctl(false, "is-active", "--quiet", unit)
	return code == 0, err
}

func (m *Manager) captureUnitState(units []string) (UnitSnapshot, error) {
	snapshot := make(UnitSnapshot, 0, len(units))
	for _, unit := range units {
		active, err := m.unitActive(unit)
		if err != nil {
			return nil, err
		}
		snapshot = append(snapshot, UnitState{unit, active})
	}
	return snapshot, nil
}

// stopActiveUnits quiesces active units; units already attempted are started
// again if quiescing fails.
func (m *Manager) stopActiveUnits(snapshot UnitSnapshot) error {
	var attempted []string
	var original error
	for index := len(snapshot) - 1; index >= 0 && original == nil; index-- {
		if !snapshot[index].Active {
			continue
		}
		// A failed stop can have taken effect before its acknowledgement was lost.
		attempted = append(attempted, snapshot[index].Unit)
		_, original = m.systemctl(true, "stop", snapshot[index].Unit)
	}
	if original == nil {
		return nil
	}
	var failures []string
	for index := len(attempted) - 1; index >= 0; index-- {
		if _, err := m.systemctl(true, "start", attempted[index]); err != nil {
			failures = append(failures, attempted[index]+": "+err.Error())
		}
	}
	if len(failures) > 0 {
		return causedErrorf(original, "Quiesce failed and previously active units could not all be restored: %s", strings.Join(failures, "; "))
	}
	return original
}

func (m *Manager) restoreUnitState(snapshot UnitSnapshot) error {
	var failures []string
	for _, item := range snapshot {
		current, err := m.unitActive(item.Unit)
		if err != nil {
			failures = append(failures, "is-active "+item.Unit+": "+err.Error())
			continue
		}
		if item.Active == current {
			continue
		}
		action := "stop"
		if item.Active {
			action = "start"
		}
		if _, err := m.systemctl(true, action, item.Unit); err != nil {
			failures = append(failures, action+" "+item.Unit+": "+err.Error())
		}
	}
	if len(failures) > 0 {
		return stateErrorf("Service state recovery failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

// reapplyRuntimeConsumers restores service state before reloading consumers
// of restored files.
//
// NetworkManager and firewalld may be part of the restore quiesce set, and
// reloading an inactive unit fails, so originally-active consumers come back
// first and only then re-read the restored configuration.
func (m *Manager) reapplyRuntimeConsumers(snapshot UnitSnapshot) error {
	if _, err := m.systemctl(true, "daemon-reload"); err != nil {
		return err
	}
	for _, unit := range []string{"NetworkManager.service", "firewalld.service"} {
		if !snapshot.get(unit) {
			continue
		}
		active, err := m.unitActive(unit)
		if err != nil {
			return err
		}
		if !active {
			if _, err := m.systemctl(true, "start", unit); err != nil {
				return err
			}
		}
	}
	if snapshot.get("NetworkManager.service") {
		result, err := m.run([]string{"nmcli", "connection", "reload"}, 60*time.Second)
		if err != nil {
			return err
		}
		if result.ReturnCode != 0 {
			return stateErrorf("NetworkManager connection profile reload failed")
		}
		if _, err := m.systemctl(true, "reload", "NetworkManager.service"); err != nil {
			return err
		}
	}
	if snapshot.get("firewalld.service") {
		if _, err := m.systemctl(true, "reload", "firewalld.service"); err != nil {
			return err
		}
	}
	return m.fn.restoreUnits(snapshot)
}

func parseUnitList(raw, variable string) ([]string, error) {
	var items []string
	if err := decodeStrict([]byte(raw), &items); err != nil {
		return nil, causedErrorf(err, "%s must be an array of unit names", variable)
	}
	seen := map[string]bool{}
	units := make([]string, 0, len(items))
	for _, item := range items {
		if _, err := NewUnitName(item); err != nil {
			return nil, causedErrorf(err, "%s must be an array of unit names", variable)
		}
		if seen[item] {
			return nil, stateErrorf("%s must not contain duplicate units", variable)
		}
		seen[item] = true
		units = append(units, item)
	}
	return units, nil
}

func (m *Manager) restoreUnits() ([]string, error) {
	if m.cfg.RestoreUnitsJSON != "" {
		return parseUnitList(m.cfg.RestoreUnitsJSON, "NAS_STATE_RESTORE_UNITS_JSON")
	}
	return []string{
		"nas-protected-services.target", "nas-managed-services-seed.service", "nas-v2-timer-identity-sync-0.timer",
		"NetworkManager.service", "firewalld.service",
	}, nil
}

var defaultQuiesceUnits = []string{
	"authentik.service", "authentik-worker.service", "nas-authentik-proxy-outpost.service", "postgresql.service",
	"nas-v2-timer-identity-sync-0.timer", "copyparty.service", "syncthing.service", "vaultwarden.service", "caddy.service",
}

// exportQuiesceUnits lists the units stopped around a consistent export.
func (m *Manager) exportQuiesceUnits() ([]string, error) {
	if m.cfg.QuiesceUnitsJSON != nil {
		return parseUnitList(*m.cfg.QuiesceUnitsJSON, "NAS_STATE_QUIESCE_UNITS_JSON")
	}
	if units, ok, err := m.effectiveQuiesceUnits(); err != nil || ok {
		return units, err
	}
	return append([]string(nil), defaultQuiesceUnits...), nil
}

type orderedKey struct {
	key   string
	value json.RawMessage
}

// orderedObject decodes one JSON object keeping key order.
func orderedObject(raw json.RawMessage) ([]orderedKey, bool) {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	var result []orderedKey
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, false
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		result = append(result, orderedKey{key, value})
	}
	return result, true
}

// effectiveQuiesceUnits adds the owner unit of every managed service in the
// effective configuration. Each name reaches systemctl, so an invalid one
// fails the export instead of being skipped.
func (m *Manager) effectiveQuiesceUnits() ([]string, bool, error) {
	raw, err := os.ReadFile(m.cfg.EffectivePath)
	if err != nil {
		return nil, false, nil
	}
	var data struct {
		Services json.RawMessage `json:"services"`
		Derived  json.RawMessage `json:"derived"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return nil, false, nil
	}
	services, servicesOK := orderedObject(data.Services)
	derived, derivedOK := orderedObject(data.Derived)
	if !servicesOK || !derivedOK {
		return nil, false, nil
	}
	managed := map[string]bool{}
	for _, service := range services {
		var declaration struct {
			Managed *bool `json:"managed"`
		}
		if json.Unmarshal(service.value, &declaration) == nil && declaration.Managed != nil && *declaration.Managed {
			managed[service.key] = true
		}
	}
	units := []string{
		"authentik.service", "authentik-worker.service", "nas-authentik-proxy-outpost.service",
		"postgresql.service", "nas-v2-timer-identity-sync-0.timer", "caddy.service",
	}
	for _, section := range derived {
		if section.key != "runtime" {
			continue
		}
		runtime, ok := orderedObject(section.value)
		if !ok {
			return nil, false, nil
		}
		for _, item := range runtime {
			var owner struct {
				OwnerUnit string `json:"ownerUnit"`
			}
			if json.Unmarshal(item.value, &owner) != nil || owner.OwnerUnit == "" || !managed[item.key] {
				continue
			}
			if _, err := NewUnitName(owner.OwnerUnit); err != nil {
				return nil, false, causedErrorf(err, "Effective configuration names an invalid owner unit for %s", item.key)
			}
			units = append(units, owner.OwnerUnit)
		}
	}
	seen := map[string]bool{}
	unique := units[:0]
	for _, unit := range units {
		if !seen[unit] {
			seen[unit] = true
			unique = append(unique, unit)
		}
	}
	return unique, true, nil
}

func (m *Manager) shouldQuiesceExport() bool {
	return m.euid() == 0 && !m.cfg.AllowUnprivileged && m.cfg.ExportQuiesce
}

// prepareDatabaseExport starts PostgreSQL again after the application
// quiesce when a database authority is exported.
func (m *Manager) prepareDatabaseExport(registry []Authority, snapshot UnitSnapshot) error {
	hasDatabase := false
	for _, authority := range registry {
		hasDatabase = hasDatabase || authority.Kind() == KindDatabase
	}
	if !hasDatabase {
		return nil
	}
	if !snapshot.get("postgresql.service") {
		return stateErrorf("PostgreSQL was not active before state export quiesce")
	}
	_, err := m.systemctl(true, "start", "postgresql.service")
	return err
}
