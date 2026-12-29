package storage

import (
	"fmt"
	"slices"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// CheckCapacity reports how full the pool is. It is the same for every backend,
// because every backend says what share of a pool is used.
func CheckCapacity(backend Backend, pool string) (Report, error) {
	pools, err := backend.Pools()
	if err != nil {
		return Report{}, err
	}
	at := slices.IndexFunc(pools, func(found Pool) bool { return found.Name == pool })
	if at < 0 {
		return Report{}, fmt.Errorf("the pool %s is not there", pool)
	}
	used := pools[at].UsedPercent
	if used < 0 {
		return Report{}, fmt.Errorf("the pool %s does not say how full it is", pool)
	}
	report := Report{Summary: fmt.Sprintf("pool %s is %d%% full", pool, used)}
	if storageplanrule.CapacityLevel(used) != storageplanrule.CapacityFine {
		report.Problems = []string{fmt.Sprintf("%s. It warns at %d%% and fails at %d%%.", report.Summary, storageplanrule.CapacityWarn, storageplanrule.CapacityCrit)}
	}
	return report, nil
}
