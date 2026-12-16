package nasstate

import "encoding/json"

// validateBundle verifies a bundle, extracts it into private staging and
// checks its payloads without changing the system.
func (m *Manager) validateBundle(bundle string) (*Manifest, error) {
	directory, cleanup, err := m.stateTempDir("nas-state-validate.")
	if err != nil {
		return nil, err
	}
	defer cleanup()
	staging, err := m.stageBundle(bundle, directory)
	if err != nil {
		return nil, err
	}
	return staging.manifest, nil
}

// CompareResult is the drift report of one bundle against the live state.
type CompareResult struct {
	Report        DiffReport
	Drift         bool
	Indeterminate bool
}

// DiffReport is the JSON report of a comparison.
type DiffReport struct {
	SchemaVersion int             `json:"schemaVersion"`
	Bundle        string          `json:"bundle"`
	Result        string          `json:"result"`
	Drift         bool            `json:"drift"`
	Indeterminate bool            `json:"indeterminate"`
	Authorities   []AuthorityDiff `json:"authorities"`
}

// AuthorityDiff is one row of a DiffReport. The digest field that applies to
// the authority kind is always present, null when the live state is absent.
type AuthorityDiff struct {
	Name                    AuthorityName `json:"name"`
	Status                  string        `json:"status"`
	Comparison              string        `json:"comparison"`
	CurrentDigest           *string       `json:"-"`
	CurrentComparisonDigest *string       `json:"-"`
	reportsDigest           bool
	reportsComparison       bool
}

func (d AuthorityDiff) MarshalJSON() ([]byte, error) {
	row := map[string]any{"name": d.Name, "status": d.Status, "comparison": d.Comparison}
	if d.reportsDigest {
		row["currentDigest"] = d.CurrentDigest
	}
	if d.reportsComparison {
		row["currentComparisonDigest"] = d.CurrentComparisonDigest
	}
	return json.Marshal(row)
}

func (m *Manager) compareBundle(bundle string) (CompareResult, error) {
	directory, cleanup, err := m.stateTempDir("nas-state-diff.")
	if err != nil {
		return CompareResult{}, err
	}
	defer cleanup()
	staging, err := m.stageBundle(bundle, directory)
	if err != nil {
		return CompareResult{}, err
	}
	registry, err := m.registryByName()
	if err != nil {
		return CompareResult{}, err
	}
	overall := "match"
	rows := make([]AuthorityDiff, 0, len(staging.manifest.Entries))
	for _, entry := range staging.manifest.Entries {
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return CompareResult{}, err
		}
		comparison := "match"
		var current *string
		var rowStatus string
		switch {
		case entry.Status == StatusAbsent:
			exists := true
			if authority.Kind() == KindPath {
				if exists, err = pathExists(authority.Source()); err != nil {
					return CompareResult{}, err
				}
			}
			rowStatus = "match-absent"
			if exists {
				rowStatus = "drift"
			}
		case entry.Status != StatusCaptured:
			rowStatus, comparison = string(entry.Status), "indeterminate"
		case authority.Kind() == KindDatabase:
			digest, err := m.fn.databaseDigest()
			if err != nil {
				return CompareResult{}, err
			}
			current, rowStatus = &digest, "drift"
			if entry.ComparisonDigest != nil && digest == entry.ComparisonDigest.String() {
				rowStatus = "match"
			}
		default:
			exists, err := pathExists(authority.Source())
			if err != nil {
				return CompareResult{}, err
			}
			if exists {
				digest, err := hashPath(authority.Source())
				if err != nil {
					return CompareResult{}, err
				}
				current = &digest
			}
			rowStatus = "drift"
			if current != nil && entry.Digest != nil && *current == entry.Digest.String() {
				rowStatus = "match"
			}
		}
		if rowStatus == "drift" {
			comparison, overall = "drift", "drift"
		} else if comparison == "indeterminate" && overall == "match" {
			overall = "indeterminate"
		}
		row := AuthorityDiff{Name: entry.Name, Status: rowStatus, Comparison: comparison}
		if entry.Status == StatusCaptured && authority.Kind() == KindPath {
			row.CurrentDigest, row.reportsDigest = current, true
		} else if entry.Status == StatusCaptured && authority.Kind() == KindDatabase {
			row.CurrentComparisonDigest, row.reportsComparison = current, true
		}
		rows = append(rows, row)
	}
	return CompareResult{
		Report: DiffReport{
			SchemaVersion: SchemaVersion, Bundle: bundle, Result: overall, Drift: overall == "drift",
			Indeterminate: overall == "indeterminate", Authorities: rows,
		},
		Drift: overall == "drift", Indeterminate: overall == "indeterminate",
	}, nil
}
