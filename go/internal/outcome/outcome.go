// +gobra

// Package outcome says how much of a change is in effect when a step after it
// failed. An ordinary error means that nothing changed; without the difference,
// a caller would undo or repeat a change that is complete.
package outcome

// Rollback is what became of the attempt to undo a change.
type Rollback string

const (
	None      Rollback = "none"
	Attempted Rollback = "attempted"
	// Confirmed means that the restored state was read back and compared.
	Confirmed Rollback = "confirmed"
)

// Result is the state in which a workflow ended.
type Result struct {
	Committed        bool     `json:"committed"`
	Rollback         Rollback `json:"rollback"`
	CleanupComplete  bool     `json:"cleanupComplete"`
	RecoveryRequired bool     `json:"recoveryRequired"`
}

// Error reports a change that is in effect although a later step failed: the
// directory was not synced, or old data was not removed.
type Error struct {
	What string
	Err  error
}

func (e *Error) Error() string { return e.What + " is in place, but " + e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

// Committed marks a failure after what was changed. No failure stays nil.
//
// @ decreases
func Committed(what string, err error) error {
	if err == nil {
		return nil
	}
	return &Error{What: what, Err: err}
}

// IsCommitted looks only at err itself. A committed change joined with another
// failure, or wrapped by one, is a failure.
//
// @ decreases
func IsCommitted(err error) bool {
	_, ok := err.(*Error)
	return ok
}
