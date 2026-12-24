package cloudsyncrule

import "testing"

func TestDecide(t *testing.T) {
	good := Facts{OnDataset: true, SourceKnown: true, Source: 90, TargetKnown: true, Target: 100, Deletions: 10}
	change := func(edit func(*Facts)) Facts {
		facts := good
		edit(&facts)
		return facts
	}
	for name, test := range map[string]struct {
		direction          Direction
		facts              Facts
		maxDelete, percent int
		want               Verdict
		limit              int
	}{
		"both limits are met":  {Mirror, good, 10, 10, Proceed, 10},
		"number exceeded":      {Mirror, good, 9, 100, TooManyDeletions, 0},
		"share exceeded":       {Mirror, good, 100, 9, TooManyDeletions, 0},
		"impossible limit":     {Mirror, good, 100, 101, TooManyDeletions, 0},
		"no direction":         {Undirected, good, 100, 100, Undecided, 0},
		"push without a count": {Push, Facts{OnDataset: true}, 100, 100, Proceed, 0},
		"pull off the dataset": {Pull, change(func(f *Facts) { f.OnDataset = false }), 100, 100, WrongDataset, 0},
		"source unknown":       {Mirror, change(func(f *Facts) { f.SourceKnown = false }), 100, 100, SourceUnknown, 0},
		"source empty":         {Mirror, change(func(f *Facts) { f.Source = 0 }), 100, 100, SourceEmpty, 0},
		"target unknown":       {Mirror, change(func(f *Facts) { f.TargetKnown = false }), 100, 100, TargetUnknown, 0},
	} {
		if got, limit := Decide(test.direction, test.facts, test.maxDelete, test.percent); got != test.want || limit != test.limit {
			t.Errorf("%s: %d with limit %d, want %d with %d", name, got, limit, test.want, test.limit)
		}
	}
}

func TestMissingAndOnDataset(t *testing.T) {
	if got := Missing([]string{"a", "b", "c"}, map[string]struct{}{"b": {}}); got != 2 {
		t.Error(got)
	}
	if !OnDataset(true, "zfs", "tank/nas", "tank/nas") || OnDataset(true, "zfs", "tank", "tank/nas") {
		t.Error("dataset")
	}
}
