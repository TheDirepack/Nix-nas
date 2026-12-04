// Package v2request defines the verified predicates used by the V2 control plane.
package v2request

// MatchesDesiredSnapshot compares the digests of the compiled and observed authority.
//
// @ ensures matches == (compiled != "" && compiled == observed)
// @ decreases
func MatchesDesiredSnapshot(compiled, observed string) (matches bool) {
	return compiled != "" && compiled == observed
}
