// +gobra

// Package cloudsyncrule decides whether a cloud sync task may run and how many
// files it may delete. Every answer it cannot give is a refusal.
package cloudsyncrule

import "github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"

// Direction is what a task does. The zero value is no direction.
type Direction int

const (
	Undirected Direction = iota
	// Push and Pull copy and never delete.
	Push
	Pull
	// Mirror also deletes from the remote what the NAS does not have.
	Mirror
)

// Verdict is the answer for one run. The zero value refuses.
type Verdict int

const (
	Undecided Verdict = iota
	Proceed
	// WrongDataset means that the folder is not on its expected dataset.
	WrongDataset
	// SourceUnknown means that the files of the source could not be counted.
	SourceUnknown
	SourceEmpty
	// TargetUnknown means that the files of the remote could not be counted.
	TargetUnknown
	TooManyDeletions
)

// maxFiles bounds every count, so that no product below overflows.
const maxFiles = 1 << 40

// Facts is what was observed before a run. A count is meaningful only when its
// Known flag is set.
type Facts struct {
	OnDataset   bool
	SourceKnown bool
	Source      int
	TargetKnown bool
	Target      int
	// Deletions is the number of files of the target that the source lacks.
	Deletions int
}

/*@
// AllowedSpec holds when n deletions are at most the number and the share that
// the configuration permits for a target of this many files.
ghost
decreases
pure func AllowedSpec(n, target, maxDelete, maxPercent int) bool {
	return 0 <= n && n <= maxDelete && n*100 <= target*maxPercent
}
@*/

// OnDataset reports whether a mount is the expected volume on the backend's
// kernel file system.
//
// @ ensures res == (found && storageplanrule.MountFilesystemSpec(backend) != "" && filesystem == storageplanrule.MountFilesystemSpec(backend) && dataset != "" && source == dataset)
// @ decreases
func OnDataset(found bool, backend storageplanrule.Backend, filesystem, source, dataset string) (res bool) {
	expected := storageplanrule.MountFilesystem(backend)
	return found && expected != "" && filesystem == expected && dataset != "" && source == dataset
}

// Limit is the largest number of deletions that both limits permit. A limit
// that makes no sense permits none.
//
// @ ensures 0 <= res
// @ ensures 0 < res ==> 0 <= target && AllowedSpec(res, target, maxDelete, maxPercent)
// @ ensures 0 <= target && target <= maxFiles && 0 <= maxDelete && 0 <= maxPercent && maxPercent <= 100 ==>
// @ 	res == maxDelete || (res+1)*100 > target*maxPercent
// @ decreases
func Limit(target, maxDelete, maxPercent int) (res int) {
	if target < 0 || target > maxFiles || maxDelete < 0 || maxPercent < 0 || maxPercent > 100 {
		return 0
	}
	part := target * maxPercent / 100
	if part < maxDelete {
		return part
	}
	return maxDelete
}

// Decide says whether a task may run now. limit is the number of deletions
// that the run itself must not exceed; it is 0 for everything but a mirror.
//
// @ ensures verdict == Proceed ==> facts.OnDataset && (d == Push || d == Pull || d == Mirror)
// @ ensures verdict == Proceed && d == Mirror ==> facts.SourceKnown && 0 < facts.Source && facts.TargetKnown
// @ ensures verdict == Proceed && d == Mirror ==> 0 <= facts.Deletions && facts.Deletions <= limit
// @ ensures 0 <= limit && (0 < limit ==> verdict == Proceed && d == Mirror && AllowedSpec(limit, facts.Target, maxDelete, maxPercent))
// @ ensures !facts.OnDataset ==> verdict == WrongDataset || verdict == Undecided
// @ ensures (d == Push || d == Pull) && facts.OnDataset ==> verdict == Proceed
// @ ensures d == Mirror && facts.OnDataset && facts.SourceKnown && 0 < facts.Source && facts.TargetKnown && facts.Deletions == 0 && 0 <= facts.Target && facts.Target <= maxFiles ==> verdict == Proceed
// @ decreases
func Decide(d Direction, facts Facts, maxDelete, maxPercent int) (verdict Verdict, limit int) {
	switch {
	case d != Push && d != Pull && d != Mirror:
		return Undecided, 0
	case !facts.OnDataset:
		return WrongDataset, 0
	case d != Mirror:
		return Proceed, 0
	case !facts.SourceKnown:
		return SourceUnknown, 0
	case facts.Source <= 0:
		return SourceEmpty, 0
	case !facts.TargetKnown || facts.Target < 0 || facts.Target > maxFiles || facts.Deletions < 0:
		return TargetUnknown, 0
	}
	limit = Limit(facts.Target, maxDelete, maxPercent)
	if facts.Deletions > limit {
		return TooManyDeletions, 0
	}
	return Proceed, limit
}

/*@
// missingSpec counts the first n names that are not in the source.
ghost
requires 0 <= n && n <= len(target)
decreases n
pure func missingSpec(target seq[string], source set[string], n int) int {
	return n == 0 ? 0 : missingSpec(target, source, n-1) + (target[n-1] elem source ? 0 : 1)
}
@*/

// Missing counts the files of the target that the source does not have.
//
// @ requires acc(source, 1/2)
// @ requires forall i int :: { &target[i] } 0 <= i && i < len(target) ==> acc(&target[i], 1/2)
// @ ensures acc(source, 1/2)
// @ ensures forall i int :: { &target[i] } 0 <= i && i < len(target) ==> acc(&target[i], 1/2)
// @ ensures res == missingSpec(seq(target), domain(source), len(target))
// @ decreases
func Missing(target []string, source map[string]struct{}) (res int) {
	// @ invariant 0 <= i && i <= len(target)
	// @ invariant acc(source, 1/4)
	// @ invariant forall j int :: { &target[j] } 0 <= j && j < len(target) ==> acc(&target[j], 1/4)
	// @ invariant res == missingSpec(seq(target), domain(source), i)
	// @ decreases len(target) - i
	for i := 0; i < len(target); i++ {
		if _, ok := source[target[i]]; !ok {
			res++
		}
	}
	return res
}
