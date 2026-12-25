package oplockrule

/*@
// BackupSpec holds when an operation may not run beside a backup: it replaces
// the state that the backup reads, or the programs that run it.
ghost
decreases
pure func BackupSpec(classes seq[string], onlyReads bool) bool {
	return !onlyReads && ("appliance" elem classes || "first-start" elem classes ||
		"state" elem classes || "update" elem classes)
}
@*/

// ExcludesBackup reports whether an operation with these classes must wait
// until no backup runs, and keeps a new one from starting. onlyReads names an
// operation that is part of a backup, such as the export of the control state.
//
// Changes of applications, identities and secrets do not exclude a backup: an
// upload can take hours, and locking the NAS must stop it instead of waiting.
//
// @ preserves forall j int :: { &classes[j] } 0 <= j && j < len(classes) ==> acc(&classes[j], 1/4)
// @ ensures seq(classes) == old(seq(classes))
// @ ensures res == BackupSpec(seq(classes), onlyReads)
// @ decreases
func ExcludesBackup(classes []string, onlyReads bool) (res bool) {
	if onlyReads {
		return false
	}
	return contains(classes, "appliance") || contains(classes, "first-start") ||
		contains(classes, "state") || contains(classes, "update")
}
