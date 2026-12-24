package osupdaterule

import "testing"

// The proof covers every value; this covers the answers for an end that a
// caller must never ask about.
func TestAnEndHasNoNextStep(t *testing.T) {
	for _, end := range []Step{Finished, Stopped, Recovery, Recovery + 1} {
		for _, ok := range []bool{true, false} {
			if got := Next(end, ok); got != Recovery {
				t.Errorf("Next(%d, %t) = %d", end, ok, got)
			}
			if got := Assess(end, ok, Candidate, Candidate); got != Manual {
				t.Errorf("Assess(%d, %t) = %d", end, ok, got)
			}
		}
	}
}
