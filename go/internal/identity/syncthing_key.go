package identity

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	maxSyncthingFileBytes = 1 << 20
	// ReadKeySubcommand is the hidden argument that makes this binary print the
	// Syncthing API key as the unprivileged Syncthing account.
	ReadKeySubcommand = "__read-syncthing-key"
)

var apiKeyPattern = regexp.MustCompile(`<apikey>([^<]+)</apikey>`)

// readSyncthingKey extracts the API key from the dedicated key file or, when
// there is none, from the Syncthing configuration.
func readSyncthingKey(configDir syspath.Abs) (secret.APIToken, error) {
	text, err := readBoundedText(configDir.String()+"/apikey", maxSyncthingFileBytes)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return secret.APIToken{}, err
	}
	value := strings.TrimSpace(text)
	if value == "" {
		if text, err = readBoundedText(configDir.String()+"/config.xml", maxSyncthingFileBytes); err != nil {
			return secret.APIToken{}, err
		}
		match := apiKeyPattern.FindStringSubmatch(text)
		if match == nil {
			return secret.APIToken{}, syncErr("Syncthing config does not contain an API key")
		}
		value = match[1]
	}
	key, err := secret.NewAPIToken(secret.FromBytes([]byte(value)), "Syncthing API key")
	if err != nil {
		return secret.APIToken{}, syncErr("Syncthing API key is malformed")
	}
	return key, nil
}

// syncthingKeyCommand builds the unprivileged reader child. The Syncthing
// configuration directory belongs to the syncthing account, which can replace
// these files with symlinks; reading them as root would turn that into a read
// of any root-only file, sent back to the Syncthing port. The child prints only
// a validated key, so root never parses what that account wrote.
func syncthingKeyCommand(ctx context.Context, self string, configDir syspath.Abs, uid, gid uint32) *exec.Cmd {
	// #nosec G204 -- invokes the current executable in a fixed child mode as the Syncthing account.
	cmd := exec.CommandContext(ctx, self, ReadKeySubcommand, configDir.String())
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{}}}
	return cmd
}

func syncthingKey(cfg Config) (secret.APIToken, error) {
	unavailable := syncErr("Syncthing API key is unavailable to the account %s", cfg.SyncthingUser)
	if os.Geteuid() != 0 {
		key, err := readSyncthingKey(cfg.SyncthingConfigDir)
		if err != nil {
			return secret.APIToken{}, unavailable
		}
		return key, nil
	}
	account, err := user.Lookup(cfg.SyncthingUser.String())
	if err != nil {
		return secret.APIToken{}, unavailable
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	self, selfErr := os.Executable()
	if uidErr != nil || gidErr != nil || selfErr != nil || uid == 0 {
		return secret.APIToken{}, unavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output := secret.NewCollector()
	defer output.Wipe()
	cmd := syncthingKeyCommand(ctx, self, cfg.SyncthingConfigDir, uint32(uid), uint32(gid))
	cmd.Stdout = output
	if err := cmd.Run(); err != nil {
		return secret.APIToken{}, unavailable
	}
	key, err := secret.NewAPIToken(secret.TrimTrailingNewlines(output.Secret()), "Syncthing API key")
	if err != nil {
		return secret.APIToken{}, unavailable
	}
	return key, nil
}

// PrintSyncthingKey is the body of the ReadKeySubcommand child. It refuses to
// run privileged so it can only ever read with the Syncthing account's access.
func PrintSyncthingKey(configDir string) error {
	if os.Geteuid() == 0 {
		return syncErr("The Syncthing key reader must not run as root")
	}
	dir, err := syspath.NewAbs(configDir)
	if err != nil {
		return err
	}
	key, err := readSyncthingKey(dir)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()
	return secret.DiscloseToStdout("", key, "\n")
}
