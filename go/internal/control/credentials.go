package control

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/editor"
	"github.com/TheDirepack/Nix-nas/go/internal/healthrule"
)

// credentialProblem names a credential that an application cannot use and the
// next step. It reads the metadata of the file, never its content.
func credentialProblem(credential editor.Credential, unlocked bool) string {
	info, err := os.Stat(credential.Path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) && unlocked {
		return fmt.Sprintf("The credential %q cannot be checked: %v", credential.ID, err)
	}
	regular, size := false, int64(0)
	if err == nil {
		regular, size = info.Mode().IsRegular(), info.Size()
	}
	const repair = "correct its path in the application, or run nas-secrets activate to write the credentials again"
	switch healthrule.JudgeCredential(unlocked, err == nil, regular, size) {
	case healthrule.CredentialReady:
		return ""
	case healthrule.CredentialLocked:
		return fmt.Sprintf("The credential %q is locked; unlock the NAS", credential.ID)
	case healthrule.CredentialMissing:
		return fmt.Sprintf("The credential %q is missing: there is no file %s; %s", credential.ID, credential.Path, repair)
	case healthrule.CredentialUnusable:
		return fmt.Sprintf("The credential %q is not a file: %s; %s", credential.ID, credential.Path, repair)
	case healthrule.CredentialEmpty:
	}
	return fmt.Sprintf("The credential %q is empty: %s; %s", credential.ID, credential.Path, repair)
}

// observeCredentials puts what is wrong with the credentials of an application
// in front of its other problems, because it explains them.
func (control Control) observeCredentials(row editor.Object) {
	if row["requestedMode"] == "off" {
		return
	}
	_, err := os.Stat(control.ready)
	credentials, _ := row["credentials"].([]*editor.Credential)
	var found []string
	for _, credential := range credentials {
		credential.Problem = credentialProblem(*credential, err == nil)
		if credential.Problem != "" && !slices.Contains(found, credential.Problem) {
			found = append(found, credential.Problem)
		}
	}
	problems, _ := row["problems"].([]string)
	row["problems"] = append(found, problems...)
}

// missingCredentials describes the credentials that keep applications of the
// saved desired state from starting. systemd reports only a failed assertion.
func (control Control) missingCredentials() []string {
	status, err := editor.Status(control.Options.Spec, control.Options.Schema, control.Effective)
	if err != nil {
		return nil
	}
	rows, _ := status["services"].([]editor.Object)
	var found []string
	for _, row := range rows {
		control.observeCredentials(row)
		problems, _ := row["problems"].([]string)
		for _, problem := range problems {
			found = append(found, editor.String(row["label"], "")+": "+problem)
		}
	}
	return found
}
