// Package firstrunrule decides how a first run proceeds and ends: which steps
// need manual recovery when they fail, when the final state may be published,
// which runs and job documents are admitted, and which administrator names may
// be created. Every function is pure over its inputs and verified with Gobra;
// nassetup performs the effects and acts only on these verdicts.
package firstrunrule

// The journaled steps of one first run.
const (
	StepDatabase           = "keepass-database"
	StepAuthority          = "bootstrap-authentik-authority"
	StepSecrets            = "secret-initialization"
	StepStorage            = "storage"
	StepRuntime            = "storage-runtime-preparation"
	StepAdministrator      = "local-administrator"
	StepIdentityDatabases  = "identity-database-regeneration"
	StepPermanentAuthority = "permanent-authentik-authority"
	StepActivation         = "protected-service-activation"
	StepIdentityBootstrap  = "identity-bootstrap"
	StepToken              = "identity-runtime-token"
	StepAccounts           = "identity-accounts"
	StepSetupApplication   = "setup-application-retirement"
	StepBootstrapAuthority = "bootstrap-authority-retirement"
	StepBootstrapLinux     = "bootstrap-linux-retirement"
	StepShares             = "share-directories"
	StepSyncthing          = "syncthing"
	StepPolicy             = "managed-services-policy"
	StepVerification       = "verification"
	StepPreflight          = "preflight"
	StepFinal              = "final-state"
)

/*@
ghost
decreases
pure func ManualRecoverySpec(step string) bool {
	return step == StepStorage || step == StepIdentityDatabases || step == StepBootstrapAuthority || step == StepBootstrapLinux
}

// CompleteSpec: every step before the final state, plus Syncthing and
// preflight when they are part of the run, is recorded complete.
ghost
decreases
pure func CompleteSpec(done seq[string], syncthing, preflight bool) bool {
	return StepDatabase elem done && StepAuthority elem done && StepSecrets elem done && StepStorage elem done &&
		StepRuntime elem done && StepAdministrator elem done && StepIdentityDatabases elem done &&
		StepPermanentAuthority elem done && StepActivation elem done && StepIdentityBootstrap elem done &&
		StepToken elem done && StepAccounts elem done && StepSetupApplication elem done &&
		StepBootstrapAuthority elem done && StepBootstrapLinux elem done && StepShares elem done &&
		StepPolicy elem done && StepVerification elem done &&
		(!syncthing || StepSyncthing elem done) && (!preflight || StepPreflight elem done)
}
@*/

// ManualRecovery reports the steps that destroy or retire something that
// cannot be recreated: when one fails the journal stops for manual recovery
// instead of allowing a plain retry.
//
// @ ensures res == ManualRecoverySpec(step)
// @ decreases
func ManualRecovery(step string) (res bool) {
	return step == StepStorage || step == StepIdentityDatabases || step == StepBootstrapAuthority || step == StepBootstrapLinux
}

// Repeatable reports the steps that may run again on resume when their effect
// no longer holds, for example because a reboot dropped the runtime secrets or
// left the pool unimported. The database, the regenerated identity databases,
// the first tokens and the retired bootstrap authority exist once: losing one
// needs an operator.
//
// @ ensures res ==> step != StepDatabase && step != StepIdentityDatabases && step != StepToken
// @ ensures res ==> step != StepAuthority && step != StepSecrets && step != StepPermanentAuthority
// @ ensures res ==> step != StepBootstrapAuthority && step != StepFinal
// @ decreases
func Repeatable(step string) (res bool) {
	switch step {
	case StepStorage, StepRuntime, StepAdministrator, StepActivation, StepIdentityBootstrap, StepAccounts,
		StepSetupApplication, StepBootstrapLinux, StepShares, StepSyncthing, StepPolicy, StepVerification, StepPreflight:
		return true
	}
	return false
}

// Abandonable reports the steps whose effects a new first run replaces. Every
// later step creates accounts or retires the bootstrap identity, so a journal
// that holds one can only be finished.
//
// @ ensures res == (step == StepDatabase || step == StepAuthority || step == StepSecrets || step == StepStorage)
// @ decreases
func Abandonable(step string) (res bool) {
	return step == StepDatabase || step == StepAuthority || step == StepSecrets || step == StepStorage
}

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

// hasAll reports that all four steps are recorded complete.
//
// @ preserves forall j int :: { &done[j] } 0 <= j && j < len(done) ==> acc(&done[j], 1/4)
// @ ensures seq(done) == old(seq(done))
// @ ensures res == (a elem seq(done) && b elem seq(done) && c elem seq(done) && d elem seq(done))
// @ decreases
func hasAll(done []string, a, b, c, d string) (res bool) {
	return contains(done, a) && contains(done, b) && contains(done, c) && contains(done, d)
}

// Complete reports that every step a run needs before it may publish its final
// state is recorded complete in done. The final-state step itself is not
// listed: it records the publication.
//
// @ preserves forall j int :: { &done[j] } 0 <= j && j < len(done) ==> acc(&done[j], 1/4)
// @ ensures res == CompleteSpec(seq(done), syncthing, preflight)
// @ decreases
func Complete(done []string, syncthing, preflight bool) (res bool) {
	if !hasAll(done, StepDatabase, StepAuthority, StepSecrets, StepStorage) {
		return false
	}
	if !hasAll(done, StepRuntime, StepAdministrator, StepIdentityDatabases, StepPermanentAuthority) {
		return false
	}
	if !hasAll(done, StepActivation, StepIdentityBootstrap, StepToken, StepAccounts) {
		return false
	}
	if !hasAll(done, StepSetupApplication, StepBootstrapAuthority, StepBootstrapLinux, StepShares) {
		return false
	}
	if !contains(done, StepPolicy) || !contains(done, StepVerification) {
		return false
	}
	if syncthing && !contains(done, StepSyncthing) {
		return false
	}
	return !preflight || contains(done, StepPreflight)
}

// FinalStatus is the status a completed run publishes: "complete" only when
// the final preflight ran.
//
// @ ensures ran == (runPreflight && !skip)
// @ ensures ran ==> status == "complete"
// @ ensures !ran ==> status == "complete-unverified"
// @ decreases
func FinalStatus(runPreflight, skip bool) (status string, ran bool) {
	if runPreflight && !skip {
		return "complete", true
	}
	return "complete-unverified", false
}

// FinishInterrupted reports a journal that setup may finish from a published
// completion state: one that was still running, never one stopped for manual
// recovery or failed.
//
// @ ensures res == (status == "pending" || status == "running" || status == "resuming")
// @ decreases
func FinishInterrupted(status string) (res bool) {
	return status == "pending" || status == "running" || status == "resuming"
}
