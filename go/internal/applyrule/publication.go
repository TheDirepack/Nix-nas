// Package applyrule holds the decisions of an apply: which edit is accepted, which
// generation is published or kept, which desired state follows a failure, when the
// guard rolls a change back, and what the rollback does to each unit. The workflows
// gather the facts and act.
package applyrule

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

// PublishFault is the first reason a generation is not published.
type PublishFault int

const (
	PublishOK PublishFault = iota
	PublishRevision
	PublishMixed
	PublishOutside
	PublishName
)

// Publish admits a generation: a directory directly in the root of the
// generations whose name says the revision that it was compiled from, which is
// still the desired one.
//
// @ ensures res == PublishOK ==> revisionSpec(expected) && expected == desired && direct
// @ ensures res == PublishOK ==> len(expected) <= len(name) && name[:len(expected)] == expected
// @ ensures res == PublishOK ==> forall i int :: { name[i] } 0 <= i && i < len(name) ==> nameByte(name[i])
// @ decreases
func Publish(expected, desired, name string, direct bool) (res PublishFault) {
	if !inputrule.Revision(expected) {
		return PublishRevision
	}
	if expected != desired {
		return PublishMixed
	}
	if !direct {
		return PublishOutside
	}
	if revision, _, ok := ParseName(name); !ok || revision != expected {
		return PublishName
	}
	return PublishOK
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
