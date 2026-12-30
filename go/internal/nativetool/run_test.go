package nativetool

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWaitForPollHonorsIntervalAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		Wait(t.Context(), 500*time.Millisecond)
		if elapsed := time.Since(start); elapsed != 500*time.Millisecond {
			t.Fatalf("interval elapsed %v", elapsed)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(time.Second, cancel)
		start = time.Now()
		Wait(ctx, time.Minute)
		if elapsed := time.Since(start); elapsed != time.Second {
			t.Fatalf("cancellation elapsed %v", elapsed)
		}
	})
}

func TestReconcileSystemctlHonorsCommandTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "systemctl")
	script := "#!/bin/sh\nset -eu\ntest \"$1\" = restart\ntest \"$2\" = dependent.service\nexec sleep 0.2\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	systemctl := Systemctl(path)
	if err := systemctl.Checked(t.Context(), 20*time.Millisecond, "restart", "dependent.service"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("short timeout error = %v", err)
	}
	if err := systemctl.Checked(t.Context(), 5*time.Second, "restart", "dependent.service"); err != nil {
		t.Fatalf("larger budget failed: %v", err)
	}
}

func TestCaptureBoundsNativeOutput(t *testing.T) {
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", "printf abcde; printf diagnostic >&2")
	out, detail, err := Capture(cmd, 4)
	if string(out) != "abcd" || detail != "diagnostic" || err == nil || !strings.Contains(err.Error(), "exceeds 4 bytes") {
		t.Fatalf("stdout %q, stderr %q, error %v", out, detail, err)
	}
}
