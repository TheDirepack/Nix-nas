// +gobra

package firststartrule

// PasswordMode says which passwords a first start takes after the journal that
// it found.
type PasswordMode string

// The password modes of a first start.
const (
	// FreshPasswords are new ones, so they meet the rules for new passwords.
	FreshPasswords PasswordMode = "fresh"
	// ResumePasswords are those that the unfinished run began with.
	ResumePasswords PasswordMode = "resume"
	// BlockedPasswords means that no passwords resume the run.
	BlockedPasswords PasswordMode = "blocked"
)

// PasswordsAfter decides from a journal. A run records its password verifier
// before its first step, so a journal with a step and without a verifier can
// check no passwords.
//
// @ ensures (res == ResumePasswords) == (unfinished && verified)
// @ ensures (res == BlockedPasswords) == (unfinished && !verified && started)
// @ ensures (res == FreshPasswords) == (!unfinished || (!verified && !started))
// @ decreases
func PasswordsAfter(unfinished, verified, started bool) (res PasswordMode) {
	switch {
	case !unfinished:
		return FreshPasswords
	case verified:
		return ResumePasswords
	case started:
		return BlockedPasswords
	}
	return FreshPasswords
}
