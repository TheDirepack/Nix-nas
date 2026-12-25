package appspec

import (
	"errors"
	"strings"
	"testing"
)

func retiredDocument(block any) map[string]any {
	return object{
		"schemaVersion": 3,
		"services": object{"demo": object{
			"name":     "Demo",
			"workload": object{"kind": "daemon"},
			"runtime":  object{"type": "systemd", "unit": "demo.service"},
		}},
		"backup": block,
	}
}

func TestInertBackupBlockIsDropped(t *testing.T) {
	schema := loadTestSchema(t)
	for _, block := range []any{
		object{},
		object{"remote": object{}},
		object{"remote": object{"provider": "local", "scope": "config-only", "rcloneRemote": ""}},
		object{"remote": object{"provider": "local", "scope": "config-only", "rcloneRemote": "", "rcloneConfigFile": ""}},
	} {
		document := retiredDocument(block)
		effective, err := schema.Compile(document, nil)
		if err != nil {
			t.Fatalf("%v: %v", block, err)
		}
		if _, found := effective["backup"]; found {
			t.Fatalf("%v: backup kept", block)
		}
		if _, found := document["backup"]; !found {
			t.Fatalf("%v: caller document mutated", block)
		}
	}
}

func TestRequestingBackupBlockIsRetired(t *testing.T) {
	schema := loadTestSchema(t)
	for _, block := range []any{
		object{"remote": object{"provider": "gdrive"}},
		object{"remote": object{"provider": "local", "scope": "all"}},
		object{"remote": object{"rcloneRemote": "s3:bucket/nas"}},
		object{"remote": object{"rcloneConfigFile": "/run/secrets/rclone.conf"}},
		object{"remote": object{"provider": "local", "unknown": true}},
		object{"remote": "gdrive"},
		object{"other": object{}},
		"gdrive",
		nil,
	} {
		var documentErr *DocumentError
		_, err := schema.Compile(retiredDocument(block), nil)
		if !errors.As(err, &documentErr) || documentErr.Code != "retired-field" || documentErr.Path != "$.backup" ||
			!strings.Contains(err.Error(), "nas.backup.repositoryFile") {
			t.Fatalf("%v: %v", block, err)
		}
	}
}
