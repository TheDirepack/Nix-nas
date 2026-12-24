// Package nativerule decides which values and names may be written into the
// configuration of systemd, Podman, Caddy, firewalld and Authentik.
package nativerule

// SafeDirectiveValue reports whether a string has no NUL, LF, or CR bytes.
//
// @ ensures safe ==> forall i int :: 0 <= i && i < len(value) ==> value[i] != 0 && value[i] != 10 && value[i] != 13
// @ ensures (forall i int :: 0 <= i && i < len(value) ==> value[i] != 0 && value[i] != 10 && value[i] != 13) ==> safe
// @ decreases
func SafeDirectiveValue(value string) (safe bool) {
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: 0 <= j && j < i ==> value[j] != 0 && value[j] != 10 && value[j] != 13
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case 0, '\n', '\r':
			return false
		}
	}
	return true
}

// SafeSandboxMount rejects the host root and the mount-option separator.
//
// @ ensures safe == (path != "/" && (forall i int :: 0 <= i && i < len(path) ==> path[i] != ':'))
// @ decreases
func SafeSandboxMount(path string) (safe bool) {
	if path == "/" {
		return false
	}
	// @ invariant 0 <= i && i <= len(path)
	// @ invariant forall j int :: 0 <= j && j < i ==> path[j] != ':'
	// @ decreases len(path) - i
	for i := 0; i < len(path); i++ {
		if path[i] == ':' {
			return false
		}
	}
	return true
}
