package setupkp

import (
	"context"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type prepareOnlyRunner struct {
	cmdexec.Runner
	t *testing.T
}

func (r prepareOnlyRunner) Run(_ context.Context, c cmdexec.Command) (cmdexec.Result, error) {
	r.t.Helper()
	if c.Argv()[0] != "sudo" {
		r.t.Fatalf("unexpected command %q", c.Argv()[0])
	}
	return cmdexec.Result{}, nil
}

func (r prepareOnlyRunner) RunRoot(_ context.Context, c cmdexec.Privileged) (cmdexec.Result, error) {
	r.t.Helper()
	if c.Argv()[0] != "install" {
		r.t.Fatalf("unexpected privileged command %q", c.Argv()[0])
	}
	return cmdexec.Result{}, nil
}

func TestMoveAsideCollisionKeepsBothDatabases(t *testing.T) {
	dir := t.TempDir()
	path := syspath.MustAbs(filepath.Join(dir, "NAS.kdbx"))
	timeOfCollision := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	aside := path.String() + ".replaced-20260101T000000Z"
	for p, content := range map[string]string{path.String(): "original", aside: "previous copy"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := Database{
		Path: path, Owner: usersGroup, Runner: prepareOnlyRunner{t: t}, Escalate: true,
		Now: timeOfCollision,
	}
	pw, err := secret.NewKeePassPassword(secret.FromBytes([]byte("example fixture password")))
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Destroy()
	_, err = db.VerifyOrCreate(context.Background(), Create, pw, nil, DatasetUnencrypted)
	if !errors.Is(err, unix.EEXIST) {
		t.Fatalf("collision: %v", err)
	}
	for p, want := range map[string]string{path.String(): "original", aside: "previous copy"} {
		data, err := os.ReadFile(p)
		if err != nil || string(data) != want {
			t.Fatalf("database %s changed: %v", p, err)
		}
	}
}

func TestEncryptedDatasetNeedsItsOwnDatabase(t *testing.T) {
	path, err := syspath.NewAbs(filepath.Join(t.TempDir(), "secrets.kdbx"))
	if err != nil {
		t.Fatal(err)
	}
	db := Database{Path: path, Owner: usersGroup, Runner: prepareOnlyRunner{t: t}, Escalate: true}
	pw, err := secret.NewKeePassPassword(secret.FromBytes([]byte("example fixture password")))
	if err != nil {
		t.Fatal(err)
	}
	defer pw.Destroy()
	_, err = db.VerifyOrCreate(context.Background(), Create, pw, nil, DatasetEncrypted)
	if err == nil || !strings.Contains(err.Error(), "Copy the database of the system") {
		t.Fatalf("a new database cannot hold the key of an existing dataset: %v", err)
	}
	if _, err := os.Stat(path.String()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("database created: %v", err)
	}
}

// fakeKeePass answers like keepassxc-cli and logs its arguments. A database is
// "broken" when it does not open.
const fakeKeePass = `#!/bin/sh
echo "$*" >> "$FAKE_LOG"
for db; do :; done
read -r password
case "$1" in
db-create)
	read -r again
	[ "$password" = "$again" ] && [ -z "$FAKE_CREATE_FAILS" ] || exit 1
	echo fresh > "$db" ;;
db-info)
	[ "$(cat "$db")" != broken ] ;;
esac
`

// keepassRunner runs the fake as the current user; only the preparation of the
// parent directory needs root.
type keepassRunner struct {
	*cmdexec.OS
	prepareOnlyRunner
}

func (r keepassRunner) Run(ctx context.Context, c cmdexec.Command) (cmdexec.Result, error) {
	if c.Argv()[0] == "sudo" {
		return r.prepareOnlyRunner.Run(ctx, c)
	}
	return r.OS.Run(ctx, c)
}

func (r keepassRunner) RunRoot(ctx context.Context, c cmdexec.Privileged) (cmdexec.Result, error) {
	return r.prepareOnlyRunner.RunRoot(ctx, c)
}

func TestVerifyOrCreateNeverLosesADatabase(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	const missing, directory = "", "directory"
	for name, test := range map[string]struct {
		before      string
		mode        Mode
		dataset     DatasetEncryption
		key         bool
		createFails bool
		result      string
		refusal     string
		after       string
		preserved   int
	}{
		"verify an existing one":          {before: "good", result: "existing", after: "good"},
		"verify a missing one":            {before: missing, refusal: "does not exist"},
		"create a new one":                {before: missing, mode: Create, result: "created", after: "fresh"},
		"not a file":                      {before: directory, mode: Create, refusal: "not a regular file"},
		"opened again":                    {before: "good", mode: Create, dataset: DatasetEncrypted, result: "existing", after: "good"},
		"holds the key of the dataset":    {before: "broken", mode: Create, dataset: DatasetEncrypted, refusal: "never replaces", after: "broken"},
		"may hold the key of the dataset": {before: "broken", mode: Create, dataset: DatasetEncryption(2), refusal: "never replaces", after: "broken"},
		"replaced by one with a key file": {before: "broken", mode: Create, key: true, result: "created", after: "fresh", preserved: 1},
		"creation fails":                  {before: "broken", mode: Create, createFails: true, refusal: "could not create", after: "broken"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log, path := filepath.Join(dir, "log"), filepath.Join(dir, "NAS.kdbx")
			for file, content := range map[string]string{filepath.Join(dir, "keepassxc-cli"): fakeKeePass, path: test.before} {
				switch content {
				case missing:
				case directory:
					err = os.Mkdir(file, 0o700)
				default:
					err = os.WriteFile(file, []byte(content), 0o700)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
			t.Setenv("FAKE_LOG", log)
			if test.createFails {
				t.Setenv("FAKE_CREATE_FAILS", "1")
			}
			db := Database{Path: syspath.MustAbs(path), Owner: syspath.MustAccount(account.Username), Escalate: true,
				Runner: keepassRunner{cmdexec.NewOS(), prepareOnlyRunner{t: t}}}
			if test.key {
				key := syspath.MustAbs(filepath.Join(dir, "key"))
				db.KeyFile = &key
			}
			pw, err := secret.NewKeePassPassword(secret.FromBytes([]byte("example fixture password")))
			if err != nil {
				t.Fatal(err)
			}
			defer pw.Destroy()
			result, err := db.VerifyOrCreate(t.Context(), test.mode, pw, nil, test.dataset)
			if test.refusal == "" && (err != nil || result.Name != test.result) || test.refusal != "" && (err == nil || !strings.Contains(err.Error(), test.refusal)) {
				t.Fatalf("result = %+v, %v", result, err)
			}
			if after, _ := os.ReadFile(path); strings.TrimSpace(string(after)) != test.after {
				t.Fatalf("database = %q", after)
			}
			if copies, _ := filepath.Glob(path + ".replaced-*"); len(copies) != test.preserved {
				t.Fatalf("preserved copies = %v", copies)
			}
			commands, _ := os.ReadFile(log)
			if strings.Contains(string(commands), "example fixture password") || test.key && !strings.Contains(string(commands), "--set-key-file "+db.KeyFile.String()) {
				t.Fatalf("commands = %s", commands)
			}
		})
	}
}
