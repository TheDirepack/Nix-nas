//go:build !nasblackbox

package main

import "github.com/TheDirepack/Nix-nas/go/internal/audit"

func init() {
	recordUnlock = func(user string, succeeded bool) {
		outcome := audit.Failed
		if succeeded {
			outcome = audit.Done
		}
		audit.Record(audit.Actor{Users: []string{user}, Via: audit.ViaUnlock}, "unlock", "", outcome)
	}
}
