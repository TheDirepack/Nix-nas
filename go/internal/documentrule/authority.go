// Package documentrule bounds the desired-state documents: the names of their
// files and the work that one of them may cause.
package documentrule

const (
	// DefaultAuthority is the desired state of an installed appliance.
	DefaultAuthority  = "/var/lib/nas-control/services"
	MaxAuthorityFiles = 256
	authoritySuffix   = ".yaml"
)

// AuthorityFile admits the names of files in the desired-state directory. An
// accepted name is an application identifier with a .yaml suffix, so it cannot
// be hidden, absolute, or leave the directory.
//
// @ ensures allowed ==> 6 <= len(name) && len(name) <= 69
// @ ensures allowed ==> 'a' <= name[0] && name[0] <= 'z'
// @ ensures allowed ==> name[len(name)-5:] == authoritySuffix
// @ ensures allowed ==> forall j int :: { name[j] } 0 <= j && j < len(name)-5 ==> ('a' <= name[j] && name[j] <= 'z') || ('0' <= name[j] && name[j] <= '9') || name[j] == '-'
// @ decreases
func AuthorityFile(name string) (allowed bool) {
	if len(name) < 6 || len(name) > 69 || name[0] < 'a' || name[0] > 'z' || name[len(name)-5:] != authoritySuffix {
		return false
	}
	// @ invariant 0 <= i && i <= len(name)-5
	// @ invariant forall j int :: { name[j] } 0 <= j && j < i ==> ('a' <= name[j] && name[j] <= 'z') || ('0' <= name[j] && name[j] <= '9') || name[j] == '-'
	// @ decreases len(name) - 5 - i
	for i := 0; i < len(name)-5; i++ {
		ch := name[i]
		if !('a' <= ch && ch <= 'z') && !('0' <= ch && ch <= '9') && ch != '-' {
			return false
		}
	}
	return true
}
