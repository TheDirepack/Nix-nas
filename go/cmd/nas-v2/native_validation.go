package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

func prepareCaddyValidation(dir *os.Root, hostname string, probes, content []byte) error {
	if !caddyHostname.MatchString(hostname) {
		return fmt.Errorf("invalid appliance hostname %q", hostname)
	}
	for _, name := range []string{"data", "config"} {
		if err := dir.Mkdir(name, 0o700); err != nil {
			return err
		}
	}
	if err := dir.WriteFile("caddy-managed.conf", content, 0o600); err != nil {
		return err
	}
	wrapper := fmt.Sprintf("{\n  admin off\n}\nimport caddy-managed.conf\nhttps://%s {\n  tls internal\n%s  import %s\n}\n", hostname, probes, caddyPathSnippet)
	return dir.WriteFile("Caddyfile", []byte(wrapper), 0o600)
}

// @ requires size >= 0
// @ ensures 0 <= n && n <= size
// @ ensures available <= 0 ==> n == 0
// @ ensures 0 < available && available < size ==> n == available
// @ ensures size <= available ==> n == size
func outputPrefix(size, available int) (n int) {
	if available <= 0 {
		return 0
	}
	if available < size {
		return available
	}
	return size
}

type validatorDiagnostic struct{ Buffer bytes.Buffer }

func (out *validatorDiagnostic) String() string { return out.Buffer.String() }
func (out *validatorDiagnostic) Write(data []byte) (int, error) {
	n := outputPrefix(len(data), 4000-out.Buffer.Len())
	_, _ = out.Buffer.Write(data[:n])
	return len(data), nil
}

func validateNativeArtifact(ctx context.Context, binary, command, hostname string, probes, content []byte) (err error) {
	// @ share err
	dir /*@@@*/, err := os.MkdirTemp("", "nas-v2-validate-")
	if err != nil {
		return err
	}
	defer removeTreeInto(&err, dir)
	root /*@@@*/, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer closeInto(&err, root)

	var args []string
	var label string
	if command == "caddy-validate" {
		if err := prepareCaddyValidation(root, hostname, probes, content); err != nil {
			return err
		}
		args = []string{"validate", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile"}
		label = "Caddy rejected generated V2 configuration"
	} else {
		vmDomain := filepath.Join(dir, "domain.xml")
		if err := root.WriteFile("domain.xml", content, 0o600); err != nil {
			return err
		}
		args = []string{vmDomain}
		label = "virt-xml-validate rejected derived domain XML"
	}

	var env []string
	if command == "caddy-validate" {
		env = []string{"XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config")}
	}
	return runPinnedValidator(ctx, binary, label, dir, env, args...)
}

func runPinnedValidator(ctx context.Context, binary, label, dir string, env []string, args ...string) error {
	pinned, err := syspath.NewAbs(binary)
	if err != nil {
		return fmt.Errorf("native validator must be an absolute safe path: %w", err)
	}
	deadline, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()                                                           /*@ as context.CancelSpec @*/
	cmd := exec.CommandContext(deadline, pinned.String(), []string(args)...) // #nosec G204 G702 -- pinned validator and private staged file paths
	cmd.Dir = dir
	cmd.Env = append( /*@ perm(1/2), @*/ cmd.Environ(), env...)
	cmd.WaitDelay = time.Second
	var diagnostic /*@@@*/ validatorDiagnostic
	cmd.Stdout, cmd.Stderr = &diagnostic, &diagnostic
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", label, err, strings.TrimSpace(diagnostic.String()))
	}
	return nil
}

func runNativeValidation(ctx context.Context, command string, args []string, input io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	binary := flags.String("binary", "", "absolute path to the native validator")
	hostname := flags.String("lan-host", "nas.local", "appliance hostname")
	probePath := flags.String("probe-policy", "", "installed Caddy probe policy")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *binary == "" {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "native validator requires --binary and accepts no positional arguments")
			return 2
		}
		return 0
	}
	var probes []byte
	if command == "caddy-validate" {
		var err error
		probes, err = os.ReadFile(*probePath) // #nosec G304 G703 -- caller-selectable installed probe policy, like caddy-project
		if err != nil {
			fmt.Fprintf(stderr, "read Caddy probe policy: %v\n", err)
			return 1
		}
	}
	content, err := io.ReadAll(io.LimitReader(input, maxEffectiveBytes+1))
	if err == nil && len(content) > maxEffectiveBytes {
		err = errors.New("generated validation input exceeds its size limit")
	}
	if err == nil {
		err = validateNativeArtifact(ctx, *binary, command, *hostname, probes, content)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
