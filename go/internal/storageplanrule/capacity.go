package storageplanrule

// Fullness is how urgent the free space of a pool is.
type Fullness int

// Fullness levels, from the least urgent.
const (
	CapacityFine Fullness = iota
	CapacityWarning
	CapacityCritical
)

// A pool at the first share warns, one at the second fails its check. Both are
// shares of the pool in percent.
const (
	CapacityWarn = 80
	CapacityCrit = 90
)

// CapacityLevel judges how full a pool is.
//
// @ ensures (res == CapacityCritical) == (used >= CapacityCrit)
// @ ensures (res == CapacityWarning) == (used >= CapacityWarn && used < CapacityCrit)
// @ ensures (res == CapacityFine) == (used < CapacityWarn)
// @ decreases
func CapacityLevel(used int) (res Fullness) {
	switch {
	case used >= CapacityCrit:
		return CapacityCritical
	case used >= CapacityWarn:
		return CapacityWarning
	}
	return CapacityFine
}

// InPool reports whether the target of a replication is the pool or below it.
// Another host writes a colon before the first slash, so its pool never matches.
//
// @ ensures res == (len(pool) > 0 && (target == pool || (len(target) > len(pool) && target[:len(pool)] == pool && target[len(pool)] == '/')))
// @ decreases
func InPool(target, pool string) (res bool) {
	return len(pool) > 0 && (target == pool || (len(target) > len(pool) && target[:len(pool)] == pool && target[len(pool)] == '/'))
}
