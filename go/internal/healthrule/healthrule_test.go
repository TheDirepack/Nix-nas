package healthrule

import "testing"

func TestAreaTakesTheWorstAnswer(t *testing.T) {
	for _, test := range []struct {
		answers []State
		want    State
	}{
		{nil, Unknown},
		{[]State{OK, OK}, OK},
		{[]State{OK, Unknown}, Unknown},
		{[]State{Unknown, OK}, Unknown},
		{[]State{Unknown, Stale, OK}, Stale},
		{[]State{Stale, Attention}, Attention},
		{[]State{Attention, Failed, Unknown}, Failed},
	} {
		if got := Area(test.answers); got != test.want {
			t.Errorf("%v: got %d, want %d", test.answers, got, test.want)
		}
	}
}

func TestJudgeRefusesAPhaseItDoesNotKnow(t *testing.T) {
	if got := Judge(Unit{Phase: Stopping + 1, Expected: true, Finite: true, Ran: true}); got != NotObserved {
		t.Errorf("got %d", got)
	}
}
