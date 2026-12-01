// Command nas-zfs implements the four managed ZFS lifecycle entry points.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/config"
	"github.com/TheDirepack/Nix-nas/go/internal/hardening"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/nassecrets"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

type settings struct {
	Pool, Dataset, Mountpoint, Algorithm, KeyFile, FingerprintProperty string
	Encryption                                                         bool
	ZFS, Zpool, Systemctl, MountpointTool, Mktemp, Install, Remove, ID cmdexec.Program
}

var (
	poolName         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]*$`)
	datasetComponent = regexp.MustCompile(`^[A-Za-z0-9_.:-]+$`)
	propertyName     = regexp.MustCompile(`^[a-z0-9_.-]+:[a-z0-9_.:-]+$`)
)

func validPath(path string) bool {
	return filepath.IsAbs(path) && path != "/" && filepath.Clean(path) == path &&
		strings.IndexFunc(path, unicode.IsControl) == -1
}

func (s settings) validate() error {
	parts := strings.Split(s.Dataset, "/")
	if !poolName.MatchString(s.Pool) || len(s.Dataset) >= 256 || len(parts) < 2 || parts[0] != s.Pool {
		return errors.New("managed dataset must be a child of a valid ZFS pool")
	}
	for _, part := range parts[1:] {
		if !datasetComponent.MatchString(part) || part == "." || part == ".." {
			return errors.New("invalid managed ZFS dataset name")
		}
	}
	if !validPath(s.Mountpoint) || !validPath(s.KeyFile) {
		return errors.New("managed mountpoint and key file must be clean absolute paths")
	}
	if !propertyName.MatchString(s.FingerprintProperty) {
		return errors.New("invalid ZFS key fingerprint property")
	}
	if !slices.Contains([]string{"aes-128-gcm", "aes-192-gcm", "aes-256-gcm"}, s.Algorithm) {
		return errors.New("invalid ZFS encryption algorithm")
	}
	return nil
}

type app struct {
	settings
	runner *cmdexec.OS
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e) }

func main() {
	if err := hardening.DisableDumps(); err != nil {
		fmt.Fprintln(os.Stderr, "nas-zfs: unable to disable process dumps:", err)
		os.Exit(1)
	}
	syscall.Umask(0o077)
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	const usage = "Usage: nas-zfs {nas-zfs-lock|nas-zfs-unlock|nas-zfs-create-encrypted-dataset|nas-zfs-export-recovery-key /absolute/output-file}"
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	name, args := args[0], args[1:]
	if name == "--publish-recovery-key" {
		if os.Geteuid() != 0 || len(args) != 1 || !validPath(args[0]) {
			fmt.Fprintln(os.Stderr, "recovery-key publisher requires root and an absolute output file")
			return 1
		}
		if err := publishRecoveryKey(args[0], os.Stdin, 0, 0); err != nil {
			fmt.Fprintln(os.Stderr, "publish recovery key:", err)
			return 1
		}
		return 0
	}
	switch name {
	case "nas-zfs-lock", "nas-zfs-unlock", "nas-zfs-create-encrypted-dataset", "nas-zfs-export-recovery-key":
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if name == "nas-zfs-export-recovery-key" {
		if len(args) != 1 {
			fmt.Fprintln(os.Stderr, "Usage: nas-zfs-export-recovery-key /absolute/output-file")
			return 2
		}
		if !filepath.IsAbs(args[0]) {
			fmt.Fprintln(os.Stderr, "The output path must be absolute.")
			return 2
		}
		if !validPath(args[0]) {
			fmt.Fprintln(os.Stderr, "The output path must be a clean absolute file path.")
			return 2
		}
	} else if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "Usage:", name)
		return 2
	}
	err := execute(name, args)
	if err == nil {
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
	var status exitError
	if errors.As(err, &status) {
		return int(status)
	}
	return 1
}

func execute(name string, args []string) error {
	var s settings
	if err := json.Unmarshal([]byte(os.Getenv("NAS_ZFS_CONFIG")), &s); err != nil {
		return fmt.Errorf("invalid managed ZFS configuration: %w", err)
	}
	if err := s.validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	go func() {
		select {
		case sig := <-signals:
			cancel(exitError(128 + sig.(syscall.Signal)))
		case <-ctx.Done():
		}
	}()
	a := app{settings: s, runner: cmdexec.NewOS()}
	var err error
	switch name {
	case "nas-zfs-lock":
		err = a.lock(ctx)
	case "nas-zfs-unlock":
		err = a.unlock(ctx)
	case "nas-zfs-create-encrypted-dataset":
		err = a.create(ctx)
	case "nas-zfs-export-recovery-key":
		err = a.export(ctx, args[0])
	default:
		return exitError(2)
	}
	var status exitError
	if errors.As(err, &status) && status == 125 {
		return err
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	if err == nil && name == "nas-zfs-create-encrypted-dataset" {
		fmt.Printf("Created %s as a locked ZFS encryption root. Run nas-secrets activate to stage the key, unlock it, and start the NAS services.\n", s.Dataset)
	}
	return err
}

func (a app) administrator(ctx context.Context) bool {
	result, err := a.runner.Run(ctx, cmdexec.New(a.ID, cmdexec.Word("-nG")).Stdout(cmdexec.Capture))
	return err == nil && result.OK() && slices.Contains(strings.Fields(string(result.Stdout)), "nas-administrators")
}

func (a app) readKey(ctx context.Context) (secret.HexKey, error) {
	settings, err := config.Load(os.Getenv("NAS_SECRETS_CONFIG"))
	if err != nil {
		return secret.HexKey{}, err
	}
	in := lineio.NewStdin(os.Stdin)
	source := nassecrets.FromStdin
	if in.IsTerminal() {
		source = nassecrets.FromTerminal
	}
	reader := nassecrets.App{S: settings, R: a.runner, In: in, UID: os.Getuid(), GID: os.Getgid()}
	return reader.ReadZFSKey(ctx, source)
}
