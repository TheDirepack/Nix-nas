package cockpitapi

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
)

func download(name string, raw []byte) map[string]any {
	return map[string]any{"name": name, "content": base64.StdEncoding.EncodeToString(raw)}
}

// DatabaseCopy hands out the password database, still encrypted, so that it can
// be kept outside the NAS. nas-doctor compares the record with the file.
func (a *App) DatabaseCopy() (map[string]any, error) {
	raw, err := os.ReadFile(a.Cfg.Database)
	if err != nil {
		return nil, err
	}
	if err := backupstatus.RecordDatabaseCopy(a.Cfg.DatabaseCopy, raw, time.Now()); err != nil {
		return nil, err
	}
	return download(filepath.Base(a.Cfg.Database), raw), nil
}

// CACertificate hands out the certificate that other devices must trust.
func (a *App) CACertificate() (map[string]any, error) {
	raw, err := os.ReadFile(a.Cfg.CACertificate)
	if err != nil {
		return nil, err
	}
	return download("nas-ca.crt", raw), nil
}
