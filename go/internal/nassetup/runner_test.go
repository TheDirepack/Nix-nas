package nassetup

import (
	"strings"
	"testing"
	"time"
)

func TestSecretOutputIsNeverReturnedAsText(t *testing.T) {
	result, err := osRunner{}.Exec([]string{"printf", "runtime-token"}, RunOpts{SecretOutput: true})
	mustOK(t, err)
	if result.Stdout != "" || result.ReturnCode != 0 || result.Secret.Len() != len("runtime-token") {
		t.Fatalf("stdout=%q code=%d length=%d", result.Stdout, result.ReturnCode, result.Secret.Len())
	}
	result, err = osRunner{}.Exec([]string{"sh", "-c", "echo runtime-token; echo unavailable >&2; exit 3"}, RunOpts{SecretOutput: true})
	mustOK(t, err)
	if result.ReturnCode != 3 || strings.TrimSpace(result.Stderr) != "unavailable" || result.Stdout != "" || !result.Secret.Empty() {
		t.Fatalf("code=%d stderr=%q stdout=%q", result.ReturnCode, result.Stderr, result.Stdout)
	}
	result, err = osRunner{}.Exec([]string{"sleep", "30"}, RunOpts{SecretOutput: true, Timeout: 50 * time.Millisecond})
	mustOK(t, err)
	if result.ReturnCode != 124 {
		t.Fatalf("code=%d", result.ReturnCode)
	}
}
