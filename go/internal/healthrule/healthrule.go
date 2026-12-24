// +gobra

// Package healthrule decides what an observation of the appliance proves. The
// command line, the doctor and Cockpit share these answers.
package healthrule

// State answers for one area. The zero value is Unknown, so that an area
// nobody looked at never reads as good.
type State int

const (
	Unknown State = iota
	OK
	// Stale means that the last observation is too old to rely on.
	Stale
	Attention
	Failed
)

// Worse keeps the answer that needs an administrator more. Only two good
// answers make a good one.
//
// @ ensures res == a || res == b
// @ ensures res == OK ==> a == OK && b == OK
// @ ensures a == Failed || b == Failed ==> res == Failed
// @ ensures (a == Stale || b == Stale) && res != Stale ==> res == Attention || res == Failed
// @ decreases
func Worse(a, b State) (res State) {
	switch {
	case a == Failed || b == Failed:
		return Failed
	case a == Attention || b == Attention:
		return Attention
	case a == Stale || b == Stale:
		return Stale
	case a == OK:
		return b
	}
	return a
}

// Area folds the answers of one area. An area without an answer is Unknown.
//
// @ requires forall i int :: { &answers[i] } 0 <= i && i < len(answers) ==> acc(&answers[i], 1/2)
// @ ensures forall i int :: { &answers[i] } 0 <= i && i < len(answers) ==> acc(&answers[i], 1/2)
// @ ensures len(answers) == 0 ==> res == Unknown
// @ ensures res == OK ==> forall i int :: { &answers[i] } 0 <= i && i < len(answers) ==> answers[i] == OK
// @ ensures forall i int :: { &answers[i] } 0 <= i && i < len(answers) && answers[i] == Failed ==> res == Failed
// @ decreases
func Area(answers []State) (res State) {
	if len(answers) == 0 {
		return Unknown
	}
	res = OK
	// @ invariant 0 <= i && i <= len(answers)
	// @ invariant forall j int :: { &answers[j] } 0 <= j && j < len(answers) ==> acc(&answers[j], 1/2)
	// @ invariant res == OK ==> forall j int :: { &answers[j] } 0 <= j && j < i ==> answers[j] == OK
	// @ invariant forall j int :: { &answers[j] } 0 <= j && j < i && answers[j] == Failed ==> res == Failed
	// @ decreases len(answers) - i
	for i := 0; i < len(answers); i++ {
		res = Worse(res, answers[i])
	}
	return res
}
