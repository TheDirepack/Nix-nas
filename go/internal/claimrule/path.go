// Package claimrule holds the pure security decisions of Managed Services V2
// compilation about names: which host paths a service may name, which route
// paths it may claim, and which declared capabilities, credentials, resources
// and profiles it may reference. Every function is verified with Gobra;
// internal/appspec gathers the facts from the document and acts only on the
// verdicts, keeping its error codes and messages. internal/workloadrule holds
// the decisions about services themselves.
package claimrule

import "github.com/TheDirepack/Nix-nas/go/internal/syspath"

// PathFault is the first reason a host path is refused.
type PathFault int

const (
	PathOK PathFault = iota
	PathControl
	PathRelative
	PathUnclean
	PathOutside
)

/*@
// PathSpec holds for a path without control characters that syspath admits.
ghost
decreases
pure func PathSpec(value string) PathFault {
	return !syspath.PrintableSpec(value) ? PathControl :
		(len(value) == 0 || value[0] != '/') ? PathRelative :
		!syspath.CleanSpec(value) ? PathUnclean :
		PathOK
}

// trimLen is the length of root without one trailing slash.
ghost
decreases
pure func trimLen(root string) int {
	return len(root) > 0 && root[len(root)-1] == '/' ? len(root) - 1 : len(root)
}

// BeneathSpec holds when path is root or continues root at a component
// boundary.
ghost
decreases
pure func BeneathSpec(root, path string) bool {
	return root == path || (len(path) > trimLen(root) && path[trimLen(root)] == '/' &&
		forall i int :: { path[i] } 0 <= i && i < trimLen(root) ==> path[i] == root[i])
}

// DotSegmentAt holds when a component equal to "." or ".." starts at i.
ghost
decreases
pure func DotSegmentAt(s string, i int) bool {
	return 0 <= i && i < len(s) && (i == 0 || s[i-1] == '/') && s[i] == '.' &&
		(i+1 == len(s) || s[i+1] == '/' || (s[i+1] == '.' && (i+2 == len(s) || s[i+2] == '/')))
}

ghost
decreases
pure func HasDotSegmentSpec(s string) bool {
	return exists i int :: { DotSegmentAt(s, i) } 0 <= i && i < len(s) && DotSegmentAt(s, i)
}

ghost
decreases
pure func ContainedSpec(root, value string) PathFault {
	return PathSpec(value) != PathOK ? PathSpec(value) :
		!BeneathSpec(root, value) ? PathOutside :
		PathOK
}

// A clean path has no dot component: syspath refuses it at every slash.
ghost
requires syspath.CleanSpec(s)
ensures !HasDotSegmentSpec(s)
decreases
func cleanHasNoDotSegment(s string) {
	assert reveal syspath.CleanSpec(s)
	assert s[0] == '/'
	assert len(s) > 1 ==> forall k int :: { s[k] } 0 <= k && k+1 < len(s) && s[k] == '/' ==> syspath.ComponentSpec(s, k+1)
	assert forall i int :: { DotSegmentAt(s, i) } 0 <= i && i < len(s) ==> !DotSegmentAt(s, i)
}
@*/

// Path classifies a path before any filesystem is consulted: control bytes
// first, then absoluteness, then the component rules of syspath.
//
// @ ensures res == PathSpec(value)
// @ ensures res == PathOK ==> syspath.CleanSpec(value)
// @ decreases
func Path(value string) (res PathFault) {
	// @ invariant 0 <= i && i <= len(value)
	// @ invariant forall j int :: { value[j] } 0 <= j && j < i ==> !syspath.ControlSpec(value[j])
	// @ decreases len(value) - i
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return PathControl
		}
	}
	if len(value) == 0 || value[0] != '/' {
		return PathRelative
	}
	if _, err := syspath.NewAbs(value); err != nil {
		return PathUnclean
	}
	return PathOK
}

// Beneath reports whether path is root or lies below it, by whole components.
// The root is a clean path, so the only one that ends in a slash is "/".
//
// @ requires syspath.CleanSpec(root)
// @ ensures res == BeneathSpec(root, path)
// @ decreases
func Beneath(root, path string) (res bool) {
	if root == path {
		return true
	}
	n := len(root)
	if n > 0 && root[n-1] == '/' {
		n--
	}
	if len(path) <= n {
		return false
	}
	// @ invariant 0 <= i && i <= n && n <= len(root) && n < len(path)
	// @ invariant n == trimLen(root)
	// @ invariant forall j int :: { path[j] } 0 <= j && j < i ==> path[j] == root[j]
	// @ decreases n - i
	for i := 0; i < n; i++ {
		if path[i] != root[i] {
			return false
		}
	}
	return path[n] == '/'
}

// Contained refuses a path that is unsafe, or that is not root or below it.
// An admitted path is clean: absolute, with no empty, "." or ".." component.
//
// @ requires syspath.CleanSpec(root)
// @ ensures res == ContainedSpec(root, value)
// @ ensures res == PathOK ==> syspath.CleanSpec(value) && BeneathSpec(root, value) && !HasDotSegmentSpec(value)
// @ decreases
func Contained(root, value string) (res PathFault) {
	if fault := Path(value); fault != PathOK {
		return fault
	}
	if !Beneath(root, value) {
		return PathOutside
	}
	// @ cleanHasNoDotSegment(value)
	return PathOK
}

/*@
// OverlapSpec holds when one path contains the other.
ghost
decreases
pure func OverlapSpec(a, b string) bool { return BeneathSpec(a, b) || BeneathSpec(b, a) }
@*/

// Protected returns the first root that path lies in or contains, or -1.
// Mounting either one gives a workload the files of the root.
//
// @ requires syspath.CleanSpec(path)
// @ requires acc(roots, 1/2) && forall j int :: { roots[j] } 0 <= j && j < len(roots) ==> syspath.CleanSpec(roots[j])
// @ ensures acc(roots, 1/2) && -1 <= res && res < len(roots)
// @ ensures res >= 0 ==> OverlapSpec(roots[res], path)
// @ ensures res < 0 ==> forall j int :: { roots[j] } 0 <= j && j < len(roots) ==> !OverlapSpec(roots[j], path)
// @ decreases
func Protected(roots []string, path string) (res int) {
	// @ invariant acc(roots, 1/2)
	// @ invariant forall j int :: { roots[j] } 0 <= j && j < len(roots) ==> syspath.CleanSpec(roots[j])
	// @ invariant 0 <= i && i <= len(roots)
	// @ invariant forall j int :: { roots[j] } 0 <= j && j < i ==> !OverlapSpec(roots[j], path)
	// @ decreases len(roots) - i
	for i := 0; i < len(roots); i++ {
		if Beneath(roots[i], path) || Beneath(path, roots[i]) {
			return i
		}
	}
	return -1
}
