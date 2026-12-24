package appspec

import (
	"errors"
	"maps"
)

// retiredBackupRemoteDefaults are the values the retired $.backup.remote block
// held when it requested nothing.
var retiredBackupRemoteDefaults = map[string]string{
	"provider":         "local",
	"scope":            "config-only",
	"rcloneRemote":     "",
	"rcloneConfigFile": "",
}

// RetireBackupRemote drops a $.backup block that holds only the former
// defaults. Nothing ever applied $.backup.remote; any other value is refused
// so a document cannot appear to configure an off-pool backup.
func RetireBackupRemote(document map[string]any) (map[string]any, error) {
	block, present := document["backup"]
	if !present {
		return document, nil
	}
	if !inertBackupBlock(block) {
		return nil, documentError("retired-field", "$.backup", errors.New(
			"$.backup.remote was never applied and is retired. Configure an off-pool Restic repository "+
				"with the Nix option nas.backup.repositoryFile (rclone: and other Restic backends are "+
				"supported), then remove $.backup from the desired state."))
	}
	result := maps.Clone(document)
	delete(result, "backup")
	return result, nil
}

func inertBackupBlock(block any) bool {
	fields, ok := block.(object)
	if !ok {
		return false
	}
	for key := range fields {
		if key != "remote" {
			return false
		}
	}
	remote, ok := fields["remote"]
	if !ok {
		return true
	}
	values, ok := remote.(object)
	if !ok {
		return false
	}
	for key, value := range values {
		expected, known := retiredBackupRemoteDefaults[key]
		if text, isText := value.(string); !known || !isText || text != expected {
			return false
		}
	}
	return true
}
