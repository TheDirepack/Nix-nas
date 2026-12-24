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
	[ "$password" = "$again" ] && [ ! -e "$db" ] || exit 1
	[ "$FAKE_CREATE" != fails ] || { echo partial > "$db"; exit 1; }
	echo "${FAKE_CREATE:-fresh}" > "$db" ;;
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
	replaced := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const aside = ".replaced-20260101T000000Z"
	for name, test := range map[string]struct {
		before  string
		mode    Mode
		dataset DatasetEncryption
		key     bool
		creates string
		left    map[string]string
		result  string
		refusal string
		after   string
		kept    string
	}{
		"verify an existing one":          {before: "good", result: "existing", after: "good"},
		"verify a missing one":            {before: missing, refusal: "does not exist"},
		"create a new one":                {before: missing, mode: Create, result: "created", after: "fresh"},
		"not a file":                      {before: directory, mode: Create, refusal: "not a regular file"},
		"opened again":                    {before: "good", mode: Create, dataset: DatasetEncrypted, result: "existing", after: "good"},
		"holds the key of the dataset":    {before: "broken", mode: Create, dataset: DatasetEncrypted, refusal: "never replaces", after: "broken"},
		"may hold the key of the dataset": {before: "broken", mode: Create, dataset: DatasetEncryption(2), refusal: "never replaces", after: "broken"},
		"replaced by one with a key file": {before: "broken", mode: Create, key: true, result: "created", after: "fresh", kept: "broken"},
		"creation fails":                  {before: "broken", mode: Create, creates: "fails", refusal: "could not create", after: "broken"},
		"new one does not open":           {before: "broken", mode: Create, creates: "broken", refusal: "Unable to unlock", after: "broken"},
		"interrupted creation":            {before: "broken", mode: Create, left: map[string]string{".new": "partial"}, result: "created", after: "fresh", kept: "broken"},
		"first creation was interrupted":  {before: missing, mode: Create, left: map[string]string{".new": "partial"}, result: "created", after: "fresh"},
		"name of the copy is taken":       {before: "broken", mode: Create, left: map[string]string{aside: "older copy"}, refusal: "file exists", after: "broken", kept: "older copy"},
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
			t.Setenv("FAKE_CREATE", test.creates)
			for suffix, content := range test.left {
				if err := os.WriteFile(path+suffix, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			db := Database{Path: syspath.MustAbs(path), Owner: syspath.MustAccount(account.Username), Escalate: true, Now: replaced,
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
			if kept, _ := os.ReadFile(path + aside); strings.TrimSpace(string(kept)) != test.kept {
				t.Fatalf("kept database = %q", kept)
			}
			if wantKept := test.kept != "" && test.refusal == ""; (result.Kept == path+aside) != wantKept {
				t.Fatalf("reported kept database = %q", result.Kept)
			}
			commands, _ := os.ReadFile(log)
			if strings.Contains(string(commands), "example fixture password") || test.key && !strings.Contains(string(commands), "--set-key-file "+db.KeyFile.String()) {
				t.Fatalf("commands = %s", commands)
			}
		})
	}
}
