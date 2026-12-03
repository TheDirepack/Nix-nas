// Package v2request checks input at Managed Services V2 trust boundaries.
package v2request

type Operation int

const (
	Invalid Operation = iota
	ApplyBundle
	PrepareStorage
)

// SelectOperation accepts requests containing exactly one decoded operation.
//
// @ ensures (operation == Invalid) == (hasBundle == hasStorage)
// @ ensures (operation == ApplyBundle) == (hasBundle && !hasStorage)
// @ ensures (operation == PrepareStorage) == (hasStorage && !hasBundle)
func SelectOperation(hasBundle, hasStorage bool) (operation Operation) {
	switch {
	case hasBundle && !hasStorage:
		return ApplyBundle
	case hasStorage && !hasBundle:
		return PrepareStorage
	default:
		return Invalid
	}
}
