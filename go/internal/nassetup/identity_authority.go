package nassetup

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const syncthingAddress = "127.0.0.1:8384"

// syncSyncthingForSetup starts Syncthing, waits for its API and reconciles
// the Authentik-owned folders and devices.
func (s *Setup) syncSyncthingForSetup() (json.RawMessage, error) {
	if _, err := s.runRoot([]string{"systemctl", "start", "syncthing.service"}, RunOpts{}); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 60; attempt++ {
		if s.Dial(syncthingAddress, 2*time.Second) == nil {
			break
		}
		if attempt == 59 {
			return nil, setupErrorf("Syncthing API did not become ready after service startup")
		}
		s.Sleep(time.Second)
	}
	return s.syncSyncthingChild()
}

func (s *Setup) runtimeSecretsReady() bool {
	completed, err := s.runRootNoninteractive([]string{"test", "-f", "/run/nas-secrets/ready"}, RunOpts{NoCheck: true})
	return err == nil && completed.ReturnCode == 0
}

type bootstrapRetired struct {
	BootstrapRetired bool `json:"bootstrapRetired"`
}

// retireBootstrapAuthority removes the one-time Authentik authority. Only the
// bootstrap environment values are scrubbed before activation can restart
// Authentik and recreate akadmin from them.
func (s *Setup) retireBootstrapAuthority(bootstrapRoot string, administrator Username, keepass secret.KeePassPassword) (bootstrapRetired, error) {
	retire, err := s.coordinatedChild([]string{"nas-identity-sync", "retire-bootstrap", administrator.String()})
	if err != nil {
		return bootstrapRetired{}, err
	}
	if _, err := s.runRoot(retire, RunOpts{}); err != nil {
		return bootstrapRetired{}, err
	}
	retireSecret, err := s.coordinatedChild([]string{"nas-secrets", "retire-authentik-bootstrap-stdin"})
	if err != nil {
		return bootstrapRetired{}, err
	}
	payload := secret.Lines(keepass)
	if _, err := s.runAdmin(retireSecret, RunOpts{Input: &payload, OwnErrors: true}); err != nil {
		return bootstrapRetired{}, err
	}
	// nas-authentik-bootstrap-secrets accepts the comment in place of the
	// password, so a reboot before the final state still starts Authentik.
	scrub := []string{"sed", "--in-place", "s/^AUTHENTIK_BOOTSTRAP_PASSWORD=.*/# bootstrap retired/;/^AUTHENTIK_BOOTSTRAP_/d", filepath.Join(bootstrapRoot, "authentik-credentials/environment")}
	if _, err := s.runRoot(scrub, RunOpts{}); err != nil {
		return bootstrapRetired{}, err
	}
	activate, err := s.coordinatedChild([]string{"nas-secrets", "activate-stdin"})
	if err != nil {
		return bootstrapRetired{}, err
	}
	payload = secret.Lines(keepass)
	if _, err := s.runInteractivePrivileged(activate, RunOpts{Input: &payload, OwnErrors: true}); err != nil {
		return bootstrapRetired{}, err
	}
	return bootstrapRetired{true}, nil
}

type tokensInstalled struct {
	Installed bool `json:"installed"`
}

// installRuntimeIdentityToken stores the runtime Authentik tokens: in
// KeePass through nas-secrets and as root-only boot-side files.
func (s *Setup) installRuntimeIdentityToken(keepass secret.KeePassPassword) (tokensInstalled, error) {
	command, err := s.coordinatedChild([]string{"nas-identity-sync", "bootstrap-runtime-token"})
	if err != nil {
		return tokensInstalled{}, err
	}
	completed, err := s.runRoot(command, RunOpts{SecretOutput: true})
	if err != nil {
		return tokensInstalled{}, err
	}
	runtimeLine, outpostLine, _ := completed.Secret.CutLine()
	token, tokenErr := secret.NewAPIToken(runtimeLine, "runtime token")
	outpostLine = secret.TrimTrailingNewlines(outpostLine)
	defer secret.DestroyAll(runtimeLine, outpostLine)
	outpost, outpostErr := secret.NewAPIToken(outpostLine, "outpost token")
	if tokenErr != nil || outpostErr != nil {
		return tokensInstalled{}, setupErrorf("nas-identity-sync did not return the runtime identity tokens")
	}

	set, err := s.coordinatedChild([]string{"nas-secrets", "set-authentik-runtime-stdin"})
	if err != nil {
		return tokensInstalled{}, err
	}
	payload := secret.Lines(keepass, token, outpost)
	if _, err := s.runAdmin(set, RunOpts{Input: &payload, OwnErrors: true}); err != nil {
		return tokensInstalled{}, err
	}
	for _, item := range []struct {
		value secret.APIToken
		path  string
	}{{token, s.Cfg.AuthentikToken()}, {outpost, s.Cfg.AuthentikOutpostToken()}} {
		// Locked boots need only the least-privilege outpost token; the
		// superuser token is retired after setup completes.
		payload := secret.Exact(item.value)
		if _, err := s.runRoot([]string{"install", "-m", "0400", "-o", "root", "-g", "root", "/dev/stdin", item.path}, RunOpts{Input: &payload}); err != nil {
			return tokensInstalled{}, err
		}
	}
	activate, err := s.coordinatedChild([]string{"nas-secrets", "activate-stdin"})
	if err != nil {
		return tokensInstalled{}, err
	}
	payload = secret.Lines(keepass)
	if _, err := s.runInteractivePrivileged(activate, RunOpts{Input: &payload, OwnErrors: true}); err != nil {
		return tokensInstalled{}, err
	}
	return tokensInstalled{true}, nil
}

type adopted struct {
	Adopted bool `json:"adopted"`
}

// adoptBootstrapAuthentikAuthority imports the exact running first-boot
// Authentik values into KeePass.
func (s *Setup) adoptBootstrapAuthentikAuthority(keepass secret.KeePassPassword) (adopted, error) {
	environment, envErr := os.ReadFile(s.Cfg.AuthentikEnvironment())
	tokenRaw, tokenErr := os.ReadFile(s.Cfg.AuthentikToken())
	defer clear(environment)
	defer clear(tokenRaw)
	if envErr != nil || tokenErr != nil {
		return adopted{}, setupErrorf("The running first-boot Authentik authority is unavailable")
	}
	var secretKeyText, bootstrapText []byte
	for _, line := range bytes.Split(environment, []byte("\n")) {
		switch {
		case bytes.HasPrefix(line, []byte("AUTHENTIK_SECRET_KEY=")):
			secretKeyText = bytes.TrimSpace(bytes.TrimPrefix(line, []byte("AUTHENTIK_SECRET_KEY=")))
		case bytes.HasPrefix(line, []byte("AUTHENTIK_BOOTSTRAP_PASSWORD=")):
			bootstrapText = bytes.TrimSpace(bytes.TrimPrefix(line, []byte("AUTHENTIK_BOOTSTRAP_PASSWORD=")))
		}
	}
	secretKey, err := secret.NewHexKey(secret.FromBytes(append([]byte(nil), secretKeyText...)), 128, "The first-boot Authentik secret key")
	if err != nil {
		return adopted{}, setupErrorf("The first-boot Authentik secret key is malformed")
	}
	defer secretKey.Secret().Destroy()
	token, err := secret.NewHexKey(secret.FromBytes(bytes.TrimSpace(tokenRaw)), 64, "The first-boot Authentik token")
	if err != nil {
		return adopted{}, setupErrorf("The first-boot Authentik token is malformed")
	}
	defer token.Secret().Destroy()
	password, err := secret.NewHexKey(secret.FromBytes(append([]byte(nil), bootstrapText...)), 48, "The first-boot Authentik password")
	if err != nil {
		return adopted{}, setupErrorf("The first-boot Authentik password is missing or malformed")
	}
	defer password.Secret().Destroy()

	adopt, err := s.coordinatedChild([]string{"nas-secrets", "adopt-authentik-bootstrap-stdin"})
	if err != nil {
		return adopted{}, err
	}
	payload := secret.Lines(keepass, secretKey, token, password)
	if _, err := s.runAdmin(adopt, RunOpts{Input: &payload, OwnErrors: true}); err != nil {
		return adopted{}, err
	}
	return adopted{true}, nil
}
