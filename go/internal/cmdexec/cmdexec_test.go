package cmdexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

func TestChildExitWithUnreadPayload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	payload := secret.Lines(secret.FromBytes(make([]byte, 1<<20)))
	cmd := New("true").WithStdin(payload)
	result, err := NewOS().Run(ctx, cmd)
	if err != nil || !result.OK() {
		t.Fatalf("child exit: status %d, error %v", result.Code, err)
	}
}

func TestCancellationWithUnreadPayload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	payload := secret.Lines(secret.FromBytes(make([]byte, 1<<20)))
	_, err := NewOS().Run(ctx, New("sleep", Word("10")).WithStdin(payload))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("child cancellation: %v", err)
	}
}

func TestSecretStdinRefusesSudoWithoutExactNoninteractivePrefix(t *testing.T) {
	dir := t.TempDir()
	sudo := filepath.Join(dir, "sudo")
	if err := os.WriteFile(sudo, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	runner := OS{}
	for _, program := range []Program{Sudo, Program(sudo)} {
		for _, args := range [][]Arg{nil, {Word("--"), Word("true")}, {Word("-n"), Word("true")}} {
			command := New(program, args...).WithStdin(secret.Lines(secret.FromBytes([]byte("fixture"))))
			result, err := runner.Run(context.Background(), command)
			if !errors.Is(err, ErrStart) || result.Code != 127 {
				t.Errorf("sudo with %d arguments: status %d, error %v", len(args), result.Code, err)
			}
		}
	}
}

func TestInstallSecretPipesExactBytesUsingNoninteractiveSudo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sudo")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	script := `#!/bin/sh
set -eu
test "$1" = -n
test "$2" = --
test "$3" = /pinned/install
test "$4 $5 $6 $7 $8 $9 ${10} ${11} ${12}" = "-T -m 0400 -o 0 -g 0 -- /dev/stdin"
cat > "${13}"
`
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	value := secret.FromBytes([]byte("fixture-key"))
	defer value.Destroy()
	output := filepath.Join(dir, "key")
	runner := OS{Escalate: true}
	result, err := runner.InstallSecret(context.Background(), "/pinned/install", Word(output), value)
	if err != nil || !result.OK() {
		t.Fatalf("install status %d, error %v", result.Code, err)
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "fixture-key" {
		t.Fatal("install payload changed")
	}
}

func TestPublishRecoveryKeyUsesNoninteractiveSudo(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	sudo := filepath.Join(dir, "sudo")
	script := `#!/bin/sh
set -eu
test "$#" = 5
test "$1 $2 $3 $4" = "-n -- /pinned/nas-storage --publish-recovery-key"
cat > "$5"
`
	if err := os.WriteFile(sudo, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("A0", 32)
	key, err := secret.ReadHexKey(strings.NewReader(value))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Secret().Destroy()
	output := filepath.Join(dir, "key")
	runner := OS{Escalate: true}
	result, err := runner.PublishRecoveryKey(context.Background(), "/pinned/nas-storage", Word(output), key)
	if err != nil || !result.OK() {
		t.Fatalf("publish status %d, error %v", result.Code, err)
	}
	if raw, err := os.ReadFile(output); err != nil || string(raw) != value {
		t.Fatalf("publish did not deliver the exact payload: %v", err)
	}
}
