package storage

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// LUKSHeaderDir holds compressed LUKS2 header backups beside layout.json so
// system backups include them automatically.
const LUKSHeaderDir = "/var/lib/nas-storage/luks-headers"

// luksMagic is the 6-byte signature at the start of every LUKS1/LUKS2 header.
var luksMagic = []byte{'L', 'U', 'K', 'S', 0xba, 0xbe}

// BlkidEntry is one block device stanza from `blkid -o export`.
type BlkidEntry struct {
	Device string
	Type   string
	UUID   string
	Label  string
}

// ParseBlkidExport parses `blkid -o export` output into device stanzas.
func ParseBlkidExport(output string) []BlkidEntry {
	var entries []BlkidEntry
	var cur BlkidEntry
	flush := func() {
		if cur.Device != "" {
			entries = append(entries, cur)
			cur = BlkidEntry{}
		}
	}
	for line := range strings.Lines(output) {
		line = strings.TrimSpace(line)
		if line == "" {
			flush()
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "DEVNAME":
			cur.Device = val
		case "TYPE":
			cur.Type = val
		case "UUID":
			cur.UUID = val
		case "LABEL":
			cur.Label = val
		}
	}
	flush()
	return entries
}

// ValidUUID checks that uuid is a safe filename/mapper component made only of
// ASCII hex digits and hyphens, never starting with '-'.
func ValidUUID(uuid string) bool {
	if len(uuid) == 0 || len(uuid) > 128 || uuid[0] == '-' {
		return false
	}
	for i := 0; i < len(uuid); i++ {
		c := uuid[i]
		isHex := ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
		if !isHex && c != '-' {
			return false
		}
	}
	return true
}

// MapperName is the device-mapper name for one encrypted Btrfs pool member.
func MapperName(pool, uuid string) string { return "nas-" + pool + "-" + uuid }

// MapperPath is the /dev/mapper path for one encrypted Btrfs pool member.
func MapperPath(pool, uuid string) string { return "/dev/mapper/" + MapperName(pool, uuid) }

// ParseMapperUUID extracts the LUKS UUID from a /dev/mapper/nas-<pool>-<uuid> path.
func ParseMapperUUID(pool, devPath string) (string, bool) {
	prefix := "/dev/mapper/nas-" + pool + "-"
	if !strings.HasPrefix(devPath, prefix) {
		return "", false
	}
	uuid := strings.TrimPrefix(devPath, prefix)
	if !ValidUUID(uuid) {
		return "", false
	}
	return uuid, true
}

// LUKSHeaderBackupPath is where the compressed LUKS2 header backup for uuid is stored.
func LUKSHeaderBackupPath(headerDir, pool, uuid string) string {
	if headerDir == "" {
		headerDir = LUKSHeaderDir
	}
	return filepath.Join(headerDir, pool, uuid+".hdr.gz")
}

// BackupLUKSHeader writes a compressed LUKS2 header backup for dev into
// <headerDir>/<pool>/<uuid>.hdr.gz with mode 0600.
func BackupLUKSHeader(run Run, cryptsetup, headerDir, pool, dev, uuid string) (string, error) {
	if !setuprule.ValidPool(pool) {
		return "", fmt.Errorf("invalid pool name %q", pool)
	}
	if !ValidUUID(uuid) {
		return "", fmt.Errorf("invalid LUKS UUID %q", uuid)
	}
	if cryptsetup == "" {
		cryptsetup = "cryptsetup"
	}
	if headerDir == "" {
		headerDir = LUKSHeaderDir
	}
	// cryptsetup luksHeaderBackup treats "-" as a literal filename and refuses an
	// existing target file, so stage inside a private 0700 directory on tmpfs.
	tmpParent := "/run"
	if info, err := os.Stat(tmpParent); err != nil || !info.IsDir() {
		tmpParent = ""
	}
	tmpDir, err := os.MkdirTemp(tmpParent, "nas-luks-hdr-*")
	if err != nil {
		tmpDir, err = os.MkdirTemp("", "nas-luks-hdr-*")
		if err != nil {
			return "", fmt.Errorf("create LUKS header staging dir: %w", err)
		}
	}
	defer os.RemoveAll(tmpDir)
	rawPath := filepath.Join(tmpDir, "header.bin")
	res, err := run(cryptsetup, "luksHeaderBackup", "--header-backup-file", rawPath, "--", dev)
	if err != nil {
		return "", fmt.Errorf("backup LUKS header for %s: %w", dev, err)
	}
	if res.Code != 0 {
		return "", fmt.Errorf("cryptsetup luksHeaderBackup %s: exit status %d: %s", dev, res.Code, strings.TrimSpace(res.Stderr))
	}
	raw, err := os.ReadFile(rawPath) // #nosec G304 -- private staging file created above
	if err != nil {
		return "", fmt.Errorf("read staged LUKS header: %w", err)
	}
	if len(raw) < len(luksMagic) || !bytes.Equal(raw[:len(luksMagic)], luksMagic) {
		return "", fmt.Errorf("staged LUKS header for %s is missing the LUKS signature", dev)
	}
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	poolDir := filepath.Join(headerDir, pool)
	if err := os.MkdirAll(poolDir, 0o700); err != nil {
		return "", err
	}
	dst := LUKSHeaderBackupPath(headerDir, pool, uuid)
	if err := statefile.Write(dst, compressed.Bytes(), 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

// BackupPoolLUKSHeaders discovers every LUKS2 member of pool via blkid and backs
// up its header to headerDir.
func BackupPoolLUKSHeaders(run Run, cryptsetup, blkid, headerDir, pool string) (int, error) {
	if !setuprule.ValidPool(pool) {
		return 0, fmt.Errorf("invalid pool name %q", pool)
	}
	if blkid == "" {
		blkid = "blkid"
	}
	res, err := run(blkid, "-o", "export")
	if err != nil {
		return 0, err
	}
	if res.Code != 0 && res.Code != 2 {
		return 0, fmt.Errorf("blkid: exit status %d: %s", res.Code, strings.TrimSpace(res.Stderr))
	}
	count := 0
	for _, entry := range ParseBlkidExport(res.Stdout) {
		if entry.Type != "crypto_LUKS" || entry.Label != pool || entry.UUID == "" {
			continue
		}
		if _, err := BackupLUKSHeader(run, cryptsetup, headerDir, pool, entry.Device, entry.UUID); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// VerifyLUKSHeaderBackup checks that path is a regular root-private gzip file
// containing a LUKS header signature.
func VerifyLUKSHeaderBackup(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("unsafe permissions %04o", info.Mode().Perm())
	}
	f, err := os.Open(path) // #nosec G304 -- operator/configured LUKS header backup path
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("invalid gzip header: %w", err)
	}
	defer gz.Close()
	const maxHeaderBytes = 64 * 1024 * 1024
	head := make([]byte, len(luksMagic))
	if _, err := io.ReadFull(io.LimitReader(gz, maxHeaderBytes), head); err != nil {
		return fmt.Errorf("truncated LUKS header: %w", err)
	}
	if !bytes.Equal(head, luksMagic) {
		return errors.New("missing LUKS signature")
	}
	return nil
}

// VerifyLUKSHeaderBackups checks every expected LUKS UUID for pool.
func VerifyLUKSHeaderBackups(headerDir, pool string, uuids []string) (missing, invalid []string) {
	for _, uuid := range uuids {
		path := LUKSHeaderBackupPath(headerDir, pool, uuid)
		err := VerifyLUKSHeaderBackup(path)
		if err == nil {
			continue
		}
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, uuid)
		} else {
			invalid = append(invalid, fmt.Sprintf("%s (%v)", uuid, err))
		}
	}
	return missing, invalid
}
