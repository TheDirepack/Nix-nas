package storageplanrule

// MountMode is how a Btrfs pool may be mounted given its present devices.
type MountMode int

// Mount modes for Btrfs pools.
const (
	MountRefuse MountMode = iota
	MountNormal
	MountDegradedRW
	MountDegradedRO
)

/*@
ghost
decreases
pure func btrfsMinSpec(profile string) int {
	return profile == "single" || profile == "dup" ? 1 :
		profile == "raid0" || profile == "raid1" ? 2 :
		profile == "raid1c3" ? 3 :
		profile == "raid1c4" || profile == "raid10" ? 4 : 0
}

ghost
decreases
pure func btrfsLossSpec(profile string) int {
	return profile == "single" || profile == "dup" || profile == "raid0" ? 0 :
		profile == "raid1" || profile == "raid10" ? 1 :
		profile == "raid1c3" ? 2 :
		profile == "raid1c4" ? 3 : -1
}

ghost
requires 0 <= n && n <= len(sizes)
requires forall i int :: { &sizes[i] } 0 <= i && i < n ==> acc(&sizes[i], _)
decreases n
pure func sumPrefix(sizes []int, n int) int {
	return n == 0 ? 0 : sumPrefix(sizes, n-1) + sizes[n-1]
}

ghost
decreases len(s)
pure func sumSeq(s seq[int]) int {
	return len(s) == 0 ? 0 : sumSeq(s[:len(s)-1]) + s[len(s)-1]
}

ghost
requires forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] >= 0
ensures sumSeq(s) >= 0
decreases len(s)
func sumSeqNonNeg(s seq[int]) {
	if len(s) > 0 {
		assert s[len(s)-1] >= 0
		sumSeqNonNeg(s[:len(s)-1])
	}
}

ghost
requires 0 <= idx && idx < len(s)
requires forall i int :: { s[i] } 0 <= i && i < len(s) ==> s[i] >= 0
ensures s[idx] <= sumSeq(s)
decreases len(s)
func sumSeqElemBound(s seq[int], idx int) {
	if idx < len(s)-1 {
		assert s[len(s)-1] >= 0
		sumSeqElemBound(s[:len(s)-1], idx)
	} else {
		sumSeqNonNeg(s[:len(s)-1])
	}
}

ghost
requires 0 <= idx && idx < len(s)
ensures sumSeq(s[idx = val]) == sumSeq(s) - s[idx] + val
decreases len(s)
func sumSeqUpdate(s seq[int], idx, val int) {
	u := s[idx = val]
	if idx == len(s)-1 {
		assert u[:len(s)-1] == s[:len(s)-1]
	} else {
		assert u[:len(s)-1] == s[:len(s)-1][idx = val]
		sumSeqUpdate(s[:len(s)-1], idx, val)
	}
}
@*/

// BtrfsMetadataProfile picks the metadata profile for a Btrfs data profile and
// disk count. Redundancy matches or exceeds data so a degraded mount rule is
// never weaker for metadata than for data; a single disk uses dup metadata.
//
// @ ensures dataProfile == "single" && disks == 1 ==> res == "dup"
// @ ensures dataProfile == "single" && disks > 1 ==> res == "raid1"
// @ ensures (dataProfile == "raid0" || dataProfile == "raid1" || dataProfile == "raid10") && disks >= 2 ==> res == "raid1"
// @ ensures dataProfile == "raid1c3" && disks >= 3 ==> res == "raid1c3"
// @ ensures dataProfile == "raid1c4" && disks >= 4 ==> res == "raid1c4"
// @ ensures (dataProfile == "raid5" || dataProfile == "raid6") ==> res == ""
// @ decreases
func BtrfsMetadataProfile(dataProfile string, disks int) (res string) {
	switch dataProfile {
	case "single":
		if disks == 1 {
			return "dup"
		}
		if disks > 1 {
			return "raid1"
		}
	case "raid0", "raid1", "raid10":
		if disks >= 2 {
			return "raid1"
		}
	case "raid1c3":
		if disks >= 3 {
			return "raid1c3"
		}
	case "raid1c4":
		if disks >= 4 {
			return "raid1c4"
		}
	}
	return ""
}

// btrfsMinDevices is the least number of devices required to allocate a chunk
// of profile, or 0 for an unknown or refused profile.
//
// @ ensures res == btrfsMinSpec(profile)
// @ decreases
func btrfsMinDevices(profile string) (res int) {
	switch profile {
	case "single", "dup":
		return 1
	case "raid0", "raid1":
		return 2
	case "raid1c3":
		return 3
	case "raid1c4", "raid10":
		return 4
	}
	return 0
}

// btrfsMaxMissing is the maximum number of missing devices that profile can
// still read from, or -1 for an unknown or refused profile.
//
// @ ensures res == btrfsLossSpec(profile)
// @ decreases
func btrfsMaxMissing(profile string) (res int) {
	switch profile {
	case "single", "dup", "raid0":
		return 0
	case "raid1", "raid10":
		return 1
	case "raid1c3":
		return 2
	case "raid1c4":
		return 3
	}
	return -1
}

// BtrfsDegradedMount decides whether a Btrfs pool with dataProfile and
// metaProfile may be mounted when present out of total devices are available.
// A layout that can still allocate full redundant chunks mounts degraded
// read-write; one that can only read existing copies (such as a two-disk raid1
// missing one disk) mounts degraded read-only so Btrfs cannot silently fall
// back to single chunks.
//
// @ ensures res == MountNormal ==> present == total && total >= btrfsMinSpec(dataProfile) && total >= btrfsMinSpec(metaProfile) && btrfsMinSpec(dataProfile) > 0 && btrfsMinSpec(metaProfile) > 0
// @ ensures res == MountDegradedRW ==> present < total && present > 0 && total - present <= btrfsLossSpec(dataProfile) && total - present <= btrfsLossSpec(metaProfile) && present >= btrfsMinSpec(dataProfile) && present >= btrfsMinSpec(metaProfile)
// @ ensures res == MountDegradedRO ==> present < total && present > 0 && total - present <= btrfsLossSpec(dataProfile) && total - present <= btrfsLossSpec(metaProfile) && (present < btrfsMinSpec(dataProfile) || present < btrfsMinSpec(metaProfile))
// @ ensures dataProfile == "raid5" || dataProfile == "raid6" || metaProfile == "raid5" || metaProfile == "raid6" ==> res == MountRefuse
// @ ensures dataProfile == "raid1" && metaProfile == "raid1" && total == 2 && present == 1 ==> res == MountDegradedRO
// @ ensures dataProfile == "raid1" && metaProfile == "raid1" && total == 3 && present == 2 ==> res == MountDegradedRW
// @ decreases
func BtrfsDegradedMount(dataProfile, metaProfile string, total, present int) (res MountMode) {
	dataMin, metaMin := btrfsMinDevices(dataProfile), btrfsMinDevices(metaProfile)
	dataLoss, metaLoss := btrfsMaxMissing(dataProfile), btrfsMaxMissing(metaProfile)
	if dataMin == 0 || metaMin == 0 || dataLoss < 0 || metaLoss < 0 {
		return MountRefuse
	}
	if total < dataMin || total < metaMin || present <= 0 || present > total {
		return MountRefuse
	}
	if present == total {
		return MountNormal
	}
	missing := total - present
	maxLoss := dataLoss
	if metaLoss < maxLoss {
		maxLoss = metaLoss
	}
	if missing > maxLoss {
		return MountRefuse
	}
	need := dataMin
	if metaMin > need {
		need = metaMin
	}
	if present >= need {
		return MountDegradedRW
	}
	return MountDegradedRO
}

// copyUsable computes the exact maximum space usable for k-copy Btrfs chunk
// allocation across disks of arbitrary sizes using iterative water-filling:
// whenever the largest remaining disk exceeds sum/k, it cannot be filled more
// than the other disks together, so it is capped and k drops by one.
//
// @ requires 1 <= copies && copies <= 4
// @ preserves forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> acc(&sizes[i], 1/8)
// @ requires forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> sizes[i] >= 0
// @ ensures res >= 0
// @ ensures len(sizes) < copies ==> res == 0
// @ ensures copies * res <= sumPrefix(sizes, len(sizes))
// @ ensures copies == 1 && len(sizes) == 1 ==> res == sizes[0]
// @ decreases
func copyUsable(copies int, sizes []int) (res int) {
	active := make([]int, len(sizes))
	origSum := 0
	// @ ghost cur := seq[int]{}
	// @ invariant 0 <= i && i <= len(sizes)
	// @ invariant len(cur) == i
	// @ invariant forall j int :: { &sizes[j] } 0 <= j && j < len(sizes) ==> acc(&sizes[j], 1/8) && sizes[j] >= 0
	// @ invariant forall j int :: { &active[j] } 0 <= j && j < len(active) ==> acc(&active[j])
	// @ invariant forall j int :: { &active[j] } 0 <= j && j < i ==> active[j] == cur[j] && cur[j] >= 0
	// @ invariant forall j int :: { cur[j] } 0 <= j && j < i ==> cur[j] >= 0
	// @ invariant origSum >= 0 && origSum == sumPrefix(sizes, i) && origSum == sumSeq(cur)
	// @ decreases len(sizes) - i
	for i := 0; i < len(sizes); i++ {
		active[i] = sizes[i]
		origSum += sizes[i]
		// @ ghost next := cur ++ seq[int]{sizes[i]}
		// @ assert next[:i] == cur
		// @ ghost cur = next
	}
	if len(sizes) < copies {
		return 0
	}
	remCopies := copies
	remSum := origSum
	// @ invariant 1 <= remCopies && remCopies <= copies
	// @ invariant len(cur) == len(active)
	// @ invariant forall j int :: { &active[j] } 0 <= j && j < len(active) ==> acc(&active[j]) && active[j] == cur[j]
	// @ invariant forall j int :: { cur[j] } 0 <= j && j < len(cur) ==> cur[j] >= 0
	// @ invariant 0 <= remSum && remSum <= origSum && remSum == sumSeq(cur)
	// @ invariant copies == 1 ==> remSum == origSum
	// @ invariant copies * remSum <= remCopies * origSum
	// @ decreases remCopies
	for remCopies > 1 {
		bestIdx := 0
		bestVal := active[0]
		// @ invariant 1 <= j && j <= len(active)
		// @ invariant forall k int :: { &active[k] } 0 <= k && k < len(active) ==> acc(&active[k]) && active[k] == cur[k]
		// @ invariant 0 <= bestIdx && bestIdx < j && bestVal == active[bestIdx] && bestVal == cur[bestIdx] && bestVal >= 0
		// @ decreases len(active) - j
		for j := 1; j < len(active); j++ {
			if active[j] > bestVal {
				bestIdx = j
				bestVal = active[j]
			}
		}
		if remCopies*bestVal <= remSum {
			break
		}
		// @ sumSeqElemBound(cur, bestIdx)
		// @ sumSeqUpdate(cur, bestIdx, 0)
		active[bestIdx] = 0
		// @ ghost cur = cur[bestIdx = 0]
		remSum -= bestVal
		remCopies--
	}
	res = remSum / remCopies
	// @ assert copies == 1 || copies == 2 || copies == 3 || copies == 4
	// @ assert remCopies == 1 || remCopies == 2 || remCopies == 3 || remCopies == 4
	return res
}

// BtrfsUsable returns the usable data space of a Btrfs profile on disks with
// the given non-negative sizes (in any uniform unit such as 512-byte sectors).
// Refused or unknown profiles and insufficient disk counts yield 0.
//
// @ preserves forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> acc(&sizes[i], 1/8)
// @ ensures res >= 0
// @ ensures profile == "raid5" || profile == "raid6" ==> res == 0
// @ ensures (forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> sizes[i] >= 0) ==> res <= sumPrefix(sizes, len(sizes))
// @ ensures (forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> sizes[i] >= 0) && (profile == "raid1" || profile == "raid10") ==> 2 * res <= sumPrefix(sizes, len(sizes))
// @ ensures (forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> sizes[i] >= 0) && profile == "raid1c3" ==> 3 * res <= sumPrefix(sizes, len(sizes))
// @ ensures (forall i int :: { &sizes[i] } 0 <= i && i < len(sizes) ==> sizes[i] >= 0) && profile == "raid1c4" ==> 4 * res <= sumPrefix(sizes, len(sizes))
// @ ensures profile == "single" && len(sizes) == 1 && sizes[0] >= 0 ==> res == sizes[0]
// @ decreases
func BtrfsUsable(profile string, sizes []int) (res int) {
	// @ invariant 0 <= i && i <= len(sizes)
	// @ invariant forall j int :: { &sizes[j] } 0 <= j && j < len(sizes) ==> acc(&sizes[j], 1/8)
	// @ invariant forall j int :: { &sizes[j] } 0 <= j && j < i ==> sizes[j] >= 0
	// @ invariant sumPrefix(sizes, i) >= 0
	// @ decreases len(sizes) - i
	for i := 0; i < len(sizes); i++ {
		if sizes[i] < 0 {
			return 0
		}
	}
	switch profile {
	case "single":
		if len(sizes) != 1 {
			return 0
		}
		return copyUsable(1, sizes)
	case "raid0":
		return 2 * copyUsable(2, sizes)
	case "raid1":
		return copyUsable(2, sizes)
	case "raid1c3":
		return copyUsable(3, sizes)
	case "raid1c4":
		return copyUsable(4, sizes)
	case "raid10":
		return 2 * copyUsable(4, sizes)
	}
	return 0
}
