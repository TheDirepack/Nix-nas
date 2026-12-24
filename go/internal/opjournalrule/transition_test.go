package opjournalrule

import "testing"

func TestStatusTextRoundTrips(t *testing.T) {
	for state := Unknown; state <= Cancelled; state++ {
		if got := Parse(Name(state)); got != state {
			t.Errorf("Parse(Name(%d)) = %d", state, got)
		}
	}
}
