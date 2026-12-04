package v2request

const (
	MaxYAMLDepth = 200
	MaxYAMLNodes = 200000
)

type NodeDecision int

const (
	NodeAccepted NodeDecision = iota
	DepthExceeded
	NodesExceeded
)

// ReserveNode charges one expanded node, including visits through aliases.
//
// @ requires 0 <= depth
// @ requires 0 <= remaining && remaining <= MaxYAMLNodes
// @ ensures (decision == DepthExceeded) == (depth > MaxYAMLDepth)
// @ ensures (decision == NodesExceeded) == (depth <= MaxYAMLDepth && remaining == 0)
// @ ensures (decision == NodeAccepted) == (depth <= MaxYAMLDepth && remaining > 0)
// @ ensures decision == NodeAccepted ==> next == remaining-1
// @ ensures decision != NodeAccepted ==> next == remaining
// @ ensures 0 <= next && next <= remaining
// @ decreases
func ReserveNode(remaining, depth int) (next int, decision NodeDecision) {
	switch {
	case depth > MaxYAMLDepth:
		return remaining, DepthExceeded
	case remaining == 0:
		return remaining, NodesExceeded
	default:
		return remaining - 1, NodeAccepted
	}
}
