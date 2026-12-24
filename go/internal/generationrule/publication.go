// Package generationrule decides which generation of native files is published,
// which one stays, and which desired state a rollback restores.
package generationrule

import (
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	// @ "github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// MatchesDesiredSnapshot compares the digests of the compiled and observed authority.
//
// @ ensures matches == (compiled != "" && compiled == observed)
// @ decreases
func MatchesDesiredSnapshot(compiled, observed string) (matches bool) {
	return compiled != "" && compiled == observed
}

// Fault is the first reason a generation is not published.
type Fault int

const (
	OK Fault = iota
	FaultRevision
	FaultMixed
	FaultOutside
	FaultName
)

// Publish admits a generation: a directory directly in the root of the
// generations whose name says the revision that it was compiled from, which is
// still the desired one.
//
// @ ensures res == OK ==> revisionSpec(expected) && expected == desired && direct
// @ ensures res == OK ==> len(expected) <= len(name) && name[:len(expected)] == expected
// @ ensures res == OK ==> forall i int :: { name[i] } 0 <= i && i < len(name) ==> nameByte(name[i])
// @ decreases
func Publish(expected, desired, name string, direct bool) (res Fault) {
	if !inputrule.Revision(expected) {
		return FaultRevision
	}
	if expected != desired {
		return FaultMixed
	}
	if !direct {
		return FaultOutside
	}
	if revision, _, ok := ParseName(name); !ok || revision != expected {
		return FaultName
	}
	return OK
}

// Inside admits the path of a file relative to its generation. It names one
// file and cannot leave the generation.
//
// @ ensures res == (relative != "" && claimrule.PathSpec("/" + relative) == claimrule.PathOK)
// @ ensures res ==> syspath.CleanSpec("/" + relative)
// @ decreases
func Inside(relative string) (res bool) {
	return relative != "" && claimrule.Path("/"+relative) == claimrule.PathOK
}

// Removable admits the removal of a generation that is neither selected nor in
// use. newer counts the other removable ones that are younger; together with the
// selected one, retain of them stay.
//
// @ ensures res ==> !selected && !used && newer+1 >= retain
// @ ensures !selected && !used && newer+1 >= retain ==> res
// @ decreases
func Removable(selected, used bool, newer, retain int) (res bool) {
	return !selected && !used && newer+1 >= retain
}
