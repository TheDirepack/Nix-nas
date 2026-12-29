package storageplanrule

/*@
// Encrypts holds for the value of the ZFS property encryption that names a cipher.
ghost
decreases
pure func Encrypts(value string) bool {
	return value != "" && value != "-" && value != "off"
}
@*/

// Unencrypted returns the first value of the ZFS property encryption that does
// not name a cipher, or -1 when every one does.
//
// @ preserves forall i int :: { &values[i] } 0 <= i && i < len(values) ==> acc(&values[i], 1/8)
// @ ensures -1 <= at && at < len(values)
// @ ensures at == -1 ==> forall i int :: { &values[i] } 0 <= i && i < len(values) ==> Encrypts(values[i])
// @ ensures at >= 0 ==> !Encrypts(values[at])
// @ decreases
func Unencrypted(values []string) (at int) {
	// @ invariant 0 <= i && i <= len(values)
	// @ invariant forall j int :: { &values[j] } 0 <= j && j < len(values) ==> acc(&values[j], 1/8)
	// @ invariant forall j int :: { &values[j] } 0 <= j && j < i ==> Encrypts(values[j])
	// @ decreases len(values) - i
	for i := 0; i < len(values); i++ {
		if value := values[i]; value == "" || value == "-" || value == "off" {
			return i
		}
	}
	return -1
}
