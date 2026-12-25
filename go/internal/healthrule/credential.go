// +gobra

package healthrule

// Credential is what the file of a credential proves before an application starts.
type Credential int

const (
	// CredentialLocked: the NAS holds no machine secrets now.
	CredentialLocked Credential = iota
	CredentialMissing
	// CredentialUnusable: the path names a directory, a device or the like.
	CredentialUnusable
	CredentialEmpty
	CredentialReady
)

// JudgeCredential accepts only what AssertFileNotEmpty= of the generated unit
// accepts, and only while the machine secrets are active.
//
// @ ensures res == CredentialReady ==> unlocked && found && regular && size > 0
// @ ensures unlocked && found && regular && size > 0 ==> res == CredentialReady
// @ ensures !unlocked ==> res == CredentialLocked
// @ ensures unlocked && !found ==> res == CredentialMissing
// @ decreases
func JudgeCredential(unlocked, found, regular bool, size int64) (res Credential) {
	switch {
	case !unlocked:
		return CredentialLocked
	case !found:
		return CredentialMissing
	case !regular:
		return CredentialUnusable
	case size <= 0:
		return CredentialEmpty
	}
	return CredentialReady
}
