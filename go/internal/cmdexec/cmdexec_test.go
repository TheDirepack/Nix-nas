package cmdexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
