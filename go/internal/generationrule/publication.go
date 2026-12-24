// Package generationrule decides which generation of native files is published.
package generationrule

// MatchesDesiredSnapshot compares the digests of the compiled and observed authority.
//
// @ ensures matches == (compiled != "" && compiled == observed)
// @ decreases
func MatchesDesiredSnapshot(compiled, observed string) (matches bool) {
	return compiled != "" && compiled == observed
}
