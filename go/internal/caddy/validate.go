package caddy

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nativetool"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

func prepareValidation(dir *os.Root, hostname string, shared, content []byte) error {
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
		shared, hostname, siteSnippet, pathSnippet)
	return dir.WriteFile("Caddyfile", []byte(wrapper), 0o600)
}

func Validate(ctx context.Context, binary, hostname string, shared, content []byte) (err error) {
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
	if err := prepareValidation(root, hostname, shared, content); err != nil {
		return err
	}
	env := []string{"XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config")}
	return nativetool.Validate(ctx, binary, "Caddy rejected generated V2 configuration", dir, env,
		"validate", "--config", filepath.Join(dir, "Caddyfile"), "--adapter", "caddyfile")
}
