package workloadrule

// Edge is one dependency between positions of a proposed start order.
type Edge struct{ Service, Target int }

/*@
// Precedes holds when target comes before service in order.
ghost
requires acc(rank, _)
decreases
pure func Precedes(rank []int, e Edge) bool {
	return 0 <= e.Service && e.Service < len(rank) && 0 <= e.Target && e.Target < len(rank) &&
		0 <= rank[e.Target] && rank[e.Target] < rank[e.Service]
}
@*/

// Ordered checks a start order: rank gives the position of each service, or a
// negative number for one that was never placed. Every admitted edge goes to a
// strictly smaller position, so following dependencies always ends and no
// cycle exists. The order comes from an unverified search; this check alone
// decides.
//
// @ requires acc(rank, 1/2) && acc(edges, 1/2)
// @ ensures acc(rank, 1/2) && acc(edges, 1/2)
// @ ensures -1 <= bad && bad < len(edges)
// @ ensures bad < 0 ==> forall i int :: { edges[i] } 0 <= i && i < len(edges) ==> Precedes(rank, edges[i])
// @ ensures bad >= 0 ==> !Precedes(rank, edges[bad])
// @ decreases
func Ordered(rank []int, edges []Edge) (bad int) {
	// @ invariant acc(rank, 1/2) && acc(edges, 1/2)
	// @ invariant 0 <= i && i <= len(edges)
	// @ invariant forall j int :: { edges[j] } 0 <= j && j < i ==> Precedes(rank, edges[j])
	// @ decreases len(edges) - i
	for i := 0; i < len(edges); i++ {
		e := edges[i]
		if e.Service < 0 || e.Service >= len(rank) || e.Target < 0 || e.Target >= len(rank) ||
			rank[e.Target] < 0 || rank[e.Target] >= rank[e.Service] {
			return i
		}
	}
	return -1
}
