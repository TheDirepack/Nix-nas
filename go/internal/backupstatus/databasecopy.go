package backupstatus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// DatabaseEnv names the password database, and DatabaseCopyPath the record of
// its last copy outside the NAS.
const (
	DatabaseEnv      = "NAS_PASSWORD_DATABASE"
	DatabaseCopyPath = "/var/lib/nas-setup/database-copy.json"
)

// DatabaseCopy describes the content that left the NAS, not the content itself.
type DatabaseCopy struct {
	SHA256   string    `json:"sha256"`
	CopiedAt time.Time `json:"copiedAt"`
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// RecordDatabaseCopy notes that raw was handed out.
func RecordDatabaseCopy(record string, raw []byte, now time.Time) error {
	return statefile.WriteJSON(record, DatabaseCopy{SHA256: digest(raw), CopiedAt: now.UTC()}, 0o600)
}

// LastDatabaseCopy returns the last recorded copy and whether the database is
// still the same. The error is fs.ErrNotExist without a record.
func LastDatabaseCopy(database, record string) (last DatabaseCopy, current bool, err error) {
	raw, err := os.ReadFile(database) // #nosec G304 -- fixed by the configuration of the appliance
	if err != nil {
		return last, false, fmt.Errorf("the password database cannot be read: %s", err) // not fs.ErrNotExist
	}
	recorded, err := os.ReadFile(record) // #nosec G304 -- a fixed path
	if err != nil {
		return last, false, err
	}
	if err := json.Unmarshal(recorded, &last); err != nil {
		return last, false, err
	}
	return last, last.SHA256 == digest(raw), nil
}
