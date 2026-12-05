package nascommon

import (
	"regexp"
	"strings"
)

var showBlockSeparator = regexp.MustCompile(`\r?\n[ \t]*(?:\r?\n)+`)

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
		values := map[string]string{}
		for _, line := range PySplitLines(block) {
			if key, value, found := strings.Cut(line, "="); found {
				values[key] = value
			}
		}
		if unit := values["Id"]; unit != "" {
			records[unit] = values
		}
	}
	return records
}
