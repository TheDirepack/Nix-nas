package oplockrule

// The rules of the audit log say who counts as the author of an operation, and
// which operations are recorded. internal/audit reads the facts.

// Origin is where an operation comes from.
type Origin int

const (
	// OriginUnit is a unit of the appliance that no person runs.
	OriginUnit Origin = iota
	// OriginCockpit is the shared root session of Cockpit.
	OriginCockpit
	// OriginAccount is a login of a Unix account.
	OriginAccount
)

// NoLogin is the login UID of a process that no login started.
const NoLogin uint32 = 4294967295

// OriginOf prefers the login, which the kernel keeps across sudo.
//
// @ ensures (res == OriginAccount) == (loginUID != NoLogin)
// @ ensures (res == OriginCockpit) == (loginUID == NoLogin && cockpit)
// @ decreases
func OriginOf(loginUID uint32, cockpit bool) (res Origin) {
	switch {
	case loginUID != NoLogin:
		return OriginAccount
	case cockpit:
		return OriginCockpit
	}
	return OriginUnit
}

// MustRecord leaves out what changes nothing, what the request behind the
// operation already recorded, and the routine work of the units.
//
// @ ensures !recorded && !onlyReads && origin != OriginUnit ==> res
// @ ensures !recorded && !onlyReads && required ==> res
// @ ensures recorded || onlyReads ==> !res
// @ decreases
func MustRecord(origin Origin, recorded, onlyReads, required bool) (res bool) {
	return !recorded && !onlyReads && (required || origin != OriginUnit)
}
