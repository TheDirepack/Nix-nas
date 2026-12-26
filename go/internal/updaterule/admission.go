package updaterule

// Facts describe an application whose images should be replaced.
type Facts struct {
	// Containers: V2 knows the images, because it writes the containers itself.
	Containers bool
	// Applied: the saved desired state is the one that runs.
	Applied bool
	// Probed: a readiness check tells whether the new version works.
	Probed bool
	// Volumes: a container writes to a volume that V2 cannot copy.
	Volumes bool
	// Scoped: a resource has one directory per user or instance.
	Scoped bool
	// Shared: another application uses a resource that would be copied.
	Shared bool
}

// Verdict is the answer to a request for an update.
type Verdict int

const (
	RefuseKind Verdict = iota
	RefusePending
	RefuseUnproven
	RefuseVolumes
	RefuseScope
	RefuseShared
	Admit
)

// Decide admits an update only when a failed one can be noticed, and when the
// previous version gets exactly the data back that it left.
//
// @ ensures (res == Admit) == (f.Containers && f.Applied && f.Probed && !f.Volumes && !f.Scoped && !f.Shared)
// @ decreases
func Decide(f Facts) (res Verdict) {
	switch {
	case !f.Containers:
		return RefuseKind
	case !f.Applied:
		return RefusePending
	case !f.Probed:
		return RefuseUnproven
	case f.Volumes:
		return RefuseVolumes
	case f.Scoped:
		return RefuseScope
	case f.Shared:
		return RefuseShared
	}
	return Admit
}

// Copy reports whether the new version works on a copy of a resource. The
// previous version keeps the original, so a return needs no repair. The
// administrator can share data that no version converts, such as photos.
//
// @ ensures res == (writes && !together && (class == "authoritative" || class == "derived"))
// @ decreases
func Copy(class string, writes, together bool) (res bool) {
	return writes && !together && (class == "authoritative" || class == "derived")
}

// Place is one of the two places of a resource around an update.
type Place int

const (
	PlaceKeep Place = iota
	PlacePrevious
	PlaceCopy
)

// Superseded says which of the two places nothing needs any more when the next
// update begins. proven means that the new version became ready on the copy.
// own means that an earlier update made the previous place; what an
// administrator made is never removed.
//
// @ requires previous != copied
// @ ensures res == PlacePrevious ==> own && proven && desired == copied && applied == copied
// @ ensures res == PlaceCopy ==> !proven && desired == previous && applied == previous
// @ ensures res == PlacePrevious ==> desired != previous && applied != previous
// @ ensures res == PlaceCopy ==> desired != copied && applied != copied
// @ decreases
func Superseded(desired, applied, previous, copied string, own, proven bool) (res Place) {
	switch {
	case desired != applied:
		return PlaceKeep
	case desired == copied && proven && own:
		return PlacePrevious
	case desired == previous && !proven:
		return PlaceCopy
	}
	return PlaceKeep
}
