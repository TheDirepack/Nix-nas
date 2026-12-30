package nascommon

import (
	"regexp"
	"strings"
)

var showBlockSeparator = regexp.MustCompile(`\r?\n[ \t]*(?:\r?\n)+`)

// StorageHostUnitPrefix names the detached units that change the storage.
const StorageHostUnitPrefix = "nas-storage-host-"

// StorageHostQuery is the command that lists the detached storage units with
// work left; it prints nothing when they are idle. Unfiltered list-units
// includes units with pending jobs; separate state-filtered and job queries
// could both miss a job that starts between them.
func StorageHostQuery() []string {
	return []string{"systemctl", "list-units", "--plain", "--no-legend", "--no-pager", StorageHostUnitPrefix + "*.service"}
}

// ParseSystemdShow parses blank-line-separated `systemctl show` output into
// property maps keyed by each record's Id field. Records without an Id are
// dropped.
func ParseSystemdShow(output string) map[string]map[string]string {
	records := map[string]map[string]string{}
	stripped := PyStrip(output)
	if stripped == "" {
		return records
	}
	for _, block := range showBlockSeparator.Split(stripped, -1) {
		values := ParseSystemdProperties(block)
		if unit := values["Id"]; unit != "" {
			records[unit] = values
		}
	}
	return records
}

// ParseSystemdProperties parses the KEY=VALUE lines that `systemctl show`
// prints for one unit.
func ParseSystemdProperties(record string) map[string]string {
	values := map[string]string{}
	for _, line := range PySplitLines(record) {
		if key, value, found := strings.Cut(line, "="); found {
			values[key] = value
		}
	}
	return values
}
