package cockpitapi

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

func TestTheDownloadedDatabaseIsRecorded(t *testing.T) {
	directory := t.TempDir()
	database, record := filepath.Join(directory, "NAS.kdbx"), filepath.Join(directory, "copy.json")
	if err := os.WriteFile(database, []byte("encrypted\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	answer, err := New(Config{Database: database, DatabaseCopy: record}).DatabaseCopy()
	if err != nil || answer["name"] != "NAS.kdbx" || answer["content"] != base64.StdEncoding.EncodeToString([]byte("encrypted\x00")) {
		t.Fatalf("%v, %v", answer, err)
	}
	if _, current, err := backupstatus.LastDatabaseCopy(database, record); err != nil || !current {
		t.Fatalf("current %v: %v", current, err)
	}
}
