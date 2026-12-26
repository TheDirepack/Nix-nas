package cockpitapi

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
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

// CACertificate hands out the certificate that other devices must trust. Caddy
// owns the file and could put another one there, so only a certificate leaves.
func (a *App) CACertificate() (map[string]any, error) {
	raw, err := statefile.Read(a.Cfg.CACertificate, true)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("the CA file of Caddy holds no certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, errors.New("the CA file of Caddy holds no certificate")
	}
	return download("nas-ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})), nil
}
