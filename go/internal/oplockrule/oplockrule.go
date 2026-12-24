// Package oplockrule decides which privileged operations the appliance
// mutation lock admits. Every function is pure over its inputs and verified
// with Gobra; internal/oplock performs the file and flock I/O and acts only on
// these verdicts.
package oplockrule

// Appliance is the class that covers every other class.
const Appliance = "appliance"

// ClassCount is the number of operation classes.
const ClassCount = 9

// RootMode is the tmpfiles mode of the lock directory: setgid, with
// read, write and search for the owner and the operations group only.
const RootMode = 0o2770

// Status is the outcome of Normalize.
type Status int

const (
	ClassesValid   Status = 0
	ClassesEmpty   Status = 1
	ClassesUnknown Status = 2
)

// Verdict is the outcome of Admit, in the order the conditions are checked.
type Verdict int

const (
	Admitted       Verdict = 0
	TokenMalformed Verdict = 1
	LockNotHeld    Verdict = 2
	OtherOwner     Verdict = 3
	NotCovered     Verdict = 4
)

/*@
ghost
decreases
pure func KnownSpec(name string) bool {
	return name == "appliance" || name == "first-start" || name == "identity" ||
		name == "network" || name == "runtime" || name == "secrets" ||
		name == "state" || name == "storage" || name == "update"
}

ghost
requires 0 <= k && k < 9
decreases
pure func knownAt(k int) string {
	return k == 0 ? "appliance" :
		k == 1 ? "first-start" :
		k == 2 ? "identity" :
		k == 3 ? "network" :
		k == 4 ? "runtime" :
		k == 5 ? "secrets" :
		k == 6 ? "state" :
		k == 7 ? "storage" :
		"update"
}

// RankSpec is the position of a known class in the sorted class list.
ghost
decreases
pure func RankSpec(name string) int {
	return name == "appliance" ? 0 :
		name == "first-start" ? 1 :
		name == "identity" ? 2 :
		name == "network" ? 3 :
		name == "runtime" ? 4 :
		name == "secrets" ? 5 :
		name == "state" ? 6 :
		name == "storage" ? 7 :
		name == "update" ? 8 : -1
}

ghost
requires 0 <= k && k < ClassCount
ensures KnownSpec(knownAt(k)) && RankSpec(knownAt(k)) == k
decreases
func knownAtLemma(k int) {}

ghost
decreases
pure func RankedSpec(name string) bool {
	return 0 <= RankSpec(name) && RankSpec(name) < ClassCount && knownAt(RankSpec(name)) == name
}

ghost
decreases
pure func hexSpec(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f'
}

// TokenSpec is exactly 32 lowercase hexadecimal characters.
ghost
decreases
pure func TokenSpec(s string) bool {
	return len(s) == 32 && forall i int :: { s[i] } 0 <= i && i < len(s) ==> hexSpec(s[i])
}

// CoverSpec holds when a lock holding held may run requested: the appliance
// class covers everything, otherwise each requested class must be held.
ghost
decreases
pure func CoverSpec(held, requested seq[string]) bool {
	return Appliance elem held ||
		forall i int :: { requested[i] } 0 <= i && i < len(requested) ==> requested[i] elem held
}

// TrustedRootSpec holds for a lock directory owned by the expected account
// and group with exactly RootMode.
ghost
decreases
pure func TrustedRootSpec(uid, gid, mode, wantUID, wantGID uint32) bool {
	return uid == wantUID && gid == wantGID && mode == RootMode
}

// OverrideSpec holds when the environment may relocate the lock directory.
ghost
decreases
pure func OverrideSpec(euid int, unprivilegedMode bool) bool {
	return euid != 0 || unprivilegedMode
}

ghost
decreases
pure func AdmitSpec(lockHeld bool, recordDigest, tokenDigest, token string, held seq[string], heldOK bool, requested seq[string]) Verdict {
	return !TokenSpec(token) ? TokenMalformed :
		!lockHeld ? LockNotHeld :
		recordDigest != tokenDigest ? OtherOwner :
		!heldOK || !CoverSpec(held, requested) ? NotCovered :
		Admitted
}
@*/

// Known reports whether name is an operation class.
//
// @ ensures res == KnownSpec(name)
// @ ensures res ==> RankedSpec(name)
// @ decreases
func Known(name string) (res bool) {
	return name == "appliance" || name == "first-start" || name == "identity" ||
		name == "network" || name == "runtime" || name == "secrets" ||
		name == "state" || name == "storage" || name == "update"
}

// Classes returns the operation class names in sorted order.
//
// @ ensures len(res) == ClassCount
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
// @ ensures forall k int :: { res[k] } 0 <= k && k < ClassCount ==> res[k] == knownAt(k)
// @ decreases
func Classes() (res []string) {
	return []string{"appliance", "first-start", "identity", "network", "runtime", "secrets", "state", "storage", "update"}
}

// contains reports whether name is one of list.
//
// @ preserves forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j], 1/4)
// @ ensures seq(list) == old(seq(list))
// @ ensures res == (name elem seq(list))
// @ decreases
func contains(list []string, name string) (res bool) {
	// @ ghost entry := seq(list)
	// @ invariant 0 <= i && i <= len(list)
	// @ invariant forall j int :: { &list[j] } 0 <= j && j < len(list) ==> acc(&list[j], 1/4)
	// @ invariant seq(list) == entry
	// @ invariant forall j int :: { seq(list)[j] } 0 <= j && j < i ==> seq(list)[j] != name
	// @ decreases len(list) - i
	for i := 0; i < len(list); i++ {
		// @ assert seq(list)[i] == list[i]
		if list[i] == name {
			return true
		}
	}
	return false
}

// nameAt returns the k-th class in sorted order.
//
// @ requires 0 <= k && k < ClassCount
// @ ensures res == knownAt(k)
// @ decreases
func nameAt(k int) (res string) {
	switch k {
	case 0:
		return "appliance"
	case 1:
		return "first-start"
	case 2:
		return "identity"
	case 3:
		return "network"
	case 4:
		return "runtime"
	case 5:
		return "secrets"
	case 6:
		return "state"
	case 7:
		return "storage"
	}
	return "update"
}

// presence marks which of the sorted classes appear in classes.
//
// @ preserves forall j int :: { &classes[j] } 0 <= j && j < len(classes) ==> acc(&classes[j], 1/4)
// @ ensures seq(classes) == old(seq(classes))
// @ ensures len(present) == ClassCount
// @ ensures forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j])
// @ ensures forall k int :: { present[k] } 0 <= k && k < ClassCount ==> present[k] == (knownAt(k) elem seq(classes))
// @ decreases
func presence(classes []string) (present []bool) {
	// @ ghost entry := seq(classes)
	present = make([]bool, ClassCount)
	// @ invariant 0 <= k && k <= ClassCount
	// @ invariant forall j int :: { &classes[j] } 0 <= j && j < len(classes) ==> acc(&classes[j], 1/4)
	// @ invariant forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j])
	// @ invariant seq(classes) == entry
	// @ invariant len(present) == ClassCount
	// @ invariant forall j int :: { present[j] } 0 <= j && j < k ==> present[j] == (knownAt(j) elem entry)
	// @ decreases ClassCount - k
	for k := 0; k < ClassCount; k++ {
		present[k] = contains(classes, nameAt(k))
	}
	return present
}

// sortedNames lists the marked classes in sorted order.
//
// @ preserves forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j], 1/2)
// @ requires len(present) == ClassCount
// @ ensures seq(present) == old(seq(present))
// @ ensures len(out) <= ClassCount
// @ ensures forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
// @ ensures forall j int :: { out[j] } 0 <= j && j < len(out) ==> KnownSpec(out[j]) && RankedSpec(out[j]) && present[RankSpec(out[j])]
// @ ensures forall j int :: { out[j] } 0 <= j && j+1 < len(out) ==> RankSpec(out[j]) < RankSpec(out[j+1])
// @ ensures forall r int :: { present[r] } 0 <= r && r < ClassCount && present[r] ==> knownAt(r) elem seq(out)
// @ decreases
func sortedNames(present []bool) (out []string) {
	// @ ghost entry := seq(present)
	slots := make([]string, ClassCount)
	n := 0
	// @ invariant 0 <= k && k <= ClassCount
	// @ invariant 0 <= n && n <= k
	// @ invariant forall j int :: { &present[j] } 0 <= j && j < len(present) ==> acc(&present[j], 1/2)
	// @ invariant forall j int :: { &slots[j] } 0 <= j && j < len(slots) ==> acc(&slots[j])
	// @ invariant seq(present) == entry
	// @ invariant len(present) == ClassCount && len(slots) == ClassCount
	// @ invariant forall j int :: { slots[j] } 0 <= j && j < n ==> KnownSpec(slots[j]) && RankedSpec(slots[j]) && RankSpec(slots[j]) < k && entry[RankSpec(slots[j])]
	// @ invariant forall j int :: { slots[j] } 0 <= j && j+1 < n ==> RankSpec(slots[j]) < RankSpec(slots[j+1])
	// @ invariant forall r int :: { entry[r] } 0 <= r && r < k && entry[r] ==> knownAt(r) elem seq(slots)[:n]
	// @ decreases ClassCount - k
	for k := 0; k < ClassCount; k++ {
		// @ knownAtLemma(k)
		if present[k] {
			slots[n] = nameAt(k)
			n++
		}
	}
	return slots[:n]
}

// Normalize validates, deduplicates and sorts operation classes. An unknown
// class is reported by its index and takes precedence over an empty list.
//
// @ preserves forall j int :: { &classes[j] } 0 <= j && j < len(classes) ==> acc(&classes[j], 1/4)
// @ ensures seq(classes) == old(seq(classes))
// @ ensures status == ClassesEmpty ==> len(classes) == 0
// @ ensures status == ClassesUnknown ==> 0 <= at && at < len(classes) && !KnownSpec(classes[at]) &&
// @ 	forall j int :: { classes[j] } 0 <= j && j < at ==> KnownSpec(classes[j])
// @ ensures status == ClassesValid ==> 1 <= len(res) && len(res) <= ClassCount
// @ ensures status == ClassesValid ==> forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
// @ ensures status == ClassesValid ==> forall j int :: { classes[j] } 0 <= j && j < len(classes) ==> KnownSpec(classes[j]) && classes[j] elem seq(res)
// @ ensures status == ClassesValid ==> forall i int :: { res[i] } 0 <= i && i < len(res) ==> KnownSpec(res[i]) && res[i] elem seq(classes)
// @ ensures status == ClassesValid ==> forall i int :: { res[i] } 0 <= i && i+1 < len(res) ==> RankSpec(res[i]) < RankSpec(res[i+1])
// @ decreases
func Normalize(classes []string) (res []string, status Status, at int) {
	// @ ghost entry := seq(classes)
	// @ invariant 0 <= i && i <= len(classes)
	// @ invariant forall j int :: { &classes[j] } 0 <= j && j < len(classes) ==> acc(&classes[j], 1/4)
	// @ invariant seq(classes) == entry
	// @ invariant forall j int :: { classes[j] } 0 <= j && j < i ==> KnownSpec(classes[j]) && RankedSpec(classes[j])
	// @ decreases len(classes) - i
	for i := 0; i < len(classes); i++ {
		if !Known(classes[i]) {
			return nil, ClassesUnknown, i
		}
	}
	if len(classes) == 0 {
		return nil, ClassesEmpty, 0
	}
	present := presence(classes)
	res = sortedNames(present)
	// @ assert forall j int :: { classes[j] } 0 <= j && j < len(classes) ==> classes[j] elem entry
	// @ assert forall j int :: { classes[j] } 0 <= j && j < len(classes) ==> present[RankSpec(classes[j])]
	// @ assert forall j int :: { classes[j] } 0 <= j && j < len(classes) ==> knownAt(RankSpec(classes[j])) elem seq(res)
	// @ assert forall j int :: { classes[j] } 0 <= j && j < len(classes) ==> classes[j] elem seq(res)
	// @ assert classes[0] elem seq(res)
	// @ assert 1 <= len(res)
	return res, ClassesValid, 0
}

// TokenValid reports whether token is exactly 32 lowercase hexadecimal
// characters.
//
// @ ensures res == TokenSpec(token)
// @ decreases
func TokenValid(token string) (res bool) {
	if len(token) != 32 {
		return false
	}
	// @ invariant 0 <= i && i <= len(token)
	// @ invariant forall j int :: { token[j] } 0 <= j && j < i ==> hexSpec(token[j])
	// @ decreases len(token) - i
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Covers reports whether a lock holding held may run requested.
//
// @ preserves forall j int :: { &held[j] } 0 <= j && j < len(held) ==> acc(&held[j], 1/4)
// @ preserves forall j int :: { &requested[j] } 0 <= j && j < len(requested) ==> acc(&requested[j], 1/4)
// @ ensures seq(held) == old(seq(held)) && seq(requested) == old(seq(requested))
// @ ensures res == CoverSpec(seq(held), seq(requested))
// @ decreases
func Covers(held, requested []string) (res bool) {
	// @ ghost heldAtEntry := seq(held)
	// @ ghost requestedAtEntry := seq(requested)
	if contains(held, Appliance) {
		return true
	}
	// @ invariant 0 <= i && i <= len(requested)
	// @ invariant forall j int :: { &held[j] } 0 <= j && j < len(held) ==> acc(&held[j], 1/4)
	// @ invariant forall j int :: { &requested[j] } 0 <= j && j < len(requested) ==> acc(&requested[j], 1/4)
	// @ invariant seq(held) == heldAtEntry && seq(requested) == requestedAtEntry
	// @ invariant !(Appliance elem seq(held))
	// @ invariant forall j int :: { seq(requested)[j] } 0 <= j && j < i ==> seq(requested)[j] elem seq(held)
	// @ decreases len(requested) - i
	for i := 0; i < len(requested); i++ {
		// @ assert seq(requested)[i] == requested[i]
		if !contains(held, requested[i]) {
			// @ assert !(requested[i] elem seq(held))
			// @ assert !(forall j int :: { seq(requested)[j] } 0 <= j && j < len(requested) ==> seq(requested)[j] elem seq(held))
			return false
		}
	}
	// @ assert forall j int :: { seq(requested)[j] } 0 <= j && j < len(requested) ==> seq(requested)[j] elem seq(held)
	return true
}

// Admit decides whether a presented coordination token authorises requested.
// lockHeld says another process holds the flock; tokenDigest is the digest of
// token; recordDigest, held and heldOK come from the owner record (heldOK is
// false when its class list is absent or malformed). The first failing condition names the verdict.
//
// @ preserves forall j int :: { &held[j] } 0 <= j && j < len(held) ==> acc(&held[j], 1/4)
// @ preserves forall j int :: { &requested[j] } 0 <= j && j < len(requested) ==> acc(&requested[j], 1/4)
// @ ensures seq(held) == old(seq(held)) && seq(requested) == old(seq(requested))
// @ ensures res == AdmitSpec(lockHeld, recordDigest, tokenDigest, token, seq(held), heldOK, seq(requested))
// @ decreases
func Admit(lockHeld bool, recordDigest, tokenDigest, token string, held []string, heldOK bool, requested []string) (res Verdict) {
	if !TokenValid(token) {
		return TokenMalformed
	}
	if !lockHeld {
		return LockNotHeld
	}
	if recordDigest != tokenDigest {
		return OtherOwner
	}
	if !heldOK || !Covers(held, requested) {
		return NotCovered
	}
	return Admitted
}

// TrustedRoot decides whether the lock directory is the one tmpfiles created:
// uid and gid are its owner, mode its permission bits including setgid.
//
// @ ensures res == TrustedRootSpec(uid, gid, mode, wantUID, wantGID)
// @ decreases
func TrustedRoot(uid, gid, mode, wantUID, wantGID uint32) (res bool) {
	return uid == wantUID && gid == wantGID && mode == RootMode
}

// OverrideAllowed reports whether NAS_OPERATION_ROOT may relocate the lock
// directory. A root process honours it only in the explicit unprivileged-test
// mode, so a caller-controlled environment cannot redirect the lock of a
// privileged operation.
//
// @ ensures res == OverrideSpec(euid, unprivilegedMode)
// @ decreases
func OverrideAllowed(euid int, unprivilegedMode bool) (res bool) {
	return euid != 0 || unprivilegedMode
}
