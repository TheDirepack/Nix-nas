package v2request

// InstallOperation is one filesystem action authorized for a staged projection.
type InstallOperation int

const (
	DisallowedInstall InstallOperation = iota
	LinkNewProjection
	RenameProjection
	RemoveProjection
)

// SelectInstallOperation prevents unpublished transactions from replacing or deleting a destination.
//
// @ ensures unpublished && remove ==> operation == DisallowedInstall
// @ ensures unpublished && !remove ==> operation == LinkNewProjection
// @ ensures !unpublished && remove ==> operation == RemoveProjection
// @ ensures !unpublished && !remove ==> operation == RenameProjection
// @ decreases
func SelectInstallOperation(unpublished, remove bool) (operation InstallOperation) {
	if unpublished {
		if remove {
			return DisallowedInstall
		}
		return LinkNewProjection
	}
	if remove {
		return RemoveProjection
	}
	return RenameProjection
}
