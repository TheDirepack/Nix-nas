package unitplan

import (
	"maps"
	"slices"
)

type Set map[string]bool

func (members Set) Sorted() []string {
	if len(members) == 0 {
		return []string{}
	}
	return slices.Sorted(maps.Keys(members))
}

func (members Set) Without(others ...Set) Set {
	result := maps.Clone(members)
	for _, other := range others {
		for unit := range other {
			delete(result, unit)
		}
	}
	return result
}

func (members Set) Intersect(other Set) Set {
	result := Set{}
	for unit := range members {
		if other[unit] {
			result[unit] = true
		}
	}
	return result
}

func (members Set) Add(others ...Set) {
	for _, other := range others {
		maps.Copy(members, other)
	}
}
