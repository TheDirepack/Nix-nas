package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func prepareCaddyValidation(dir *os.Root, hostname string, shared, content []byte) error {
	if !inputrule.Hostname(hostname) {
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
	wrapper := fmt.Sprintf("{\n  admin off\n}\n%s\nimport caddy-managed.conf\nhttps://%s {\n  tls internal\n  import %s\n  import %s\n}\n",
		shared, hostname, caddySiteSnippet, caddyPathSnippet)
	return dir.WriteFile("Caddyfile", []byte(wrapper), 0o600)
}

func validateCaddy(ctx context.Context, binary, hostname string, shared, content []byte) (err error) {
	dir, err := os.MkdirTemp("", "nas-v2-validate-")
	if err != nil {
		return err
	}
	defer statefile.RemoveTreeInto(&err, dir)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, root)
	if err := prepareCaddyValidation(root, hostname, shared, content); err != nil {
		return err
	}
	env := []string{"XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config")}
	return nativetool.Validate(ctx, binary, "Caddy rejected generated V2 configuration", dir, env,
		"validate", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile")
}

func validateVMDomain(ctx context.Context, binary string, content []byte) (err error) {
	dir, err := os.MkdirTemp("", "nas-v2-validate-")
	if err != nil {
		return err
	}
	defer statefile.RemoveTreeInto(&err, dir)
	path := filepath.Join(dir, "domain.xml")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return err
	}
	return nativetool.Validate(ctx, binary, "virt-xml-validate rejected derived domain XML", dir, nil, path)
}

func runNativeValidation(ctx context.Context, command string, args []string, input io.Reader, stderr io.Writer) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	binary := flags.String("binary", "", "absolute path to the native validator")
	hostname := flags.String("lan-host", "nas.local", "appliance hostname")
	policyPath := flags.String("proxy-policy", "", "installed Caddy proxy policy")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *binary == "" {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(stderr, "native validator requires --binary and accepts no positional arguments")
			return 2
		}
		return 0
	}
	var shared []byte
	if command == "caddy-validate" {
		var err error
		shared, err = os.ReadFile(*policyPath) // #nosec G304 G703 -- caller-selectable installed proxy policy, like caddy-project
		if err != nil {
			fmt.Fprintf(stderr, "read Caddy proxy policy: %v\n", err)
			return 1
		}
	}
	content, err := io.ReadAll(io.LimitReader(input, statefile.MaxBytes+1))
	if err == nil && len(content) > statefile.MaxBytes {
		err = errors.New("generated validation input exceeds its size limit")
	}
	if err == nil {
		if command == "caddy-validate" {
			err = validateCaddy(ctx, *binary, *hostname, shared, content)
		} else {
			err = validateVMDomain(ctx, *binary, content)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
