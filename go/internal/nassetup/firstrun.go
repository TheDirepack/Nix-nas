package nassetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/TheDirepack/Nix-nas/go/internal/firstrunrule"
	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/naslog"
	"github.com/TheDirepack/Nix-nas/go/internal/opjournal"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setupkp"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// stage describes how one journaled step runs and what proves it still holds.
type stage[T any] struct {
	postcondition func(result T) bool
}

// runStage runs one journaled step exactly once. A completed step is reused
// only while its postcondition still holds; otherwise the journal stops for
// manual recovery. Results are typed: they are encoded into the journal and
// decoded strictly on resume, so a damaged record can never satisfy a phase.
func runStage[T any](journal *opjournal.OperationJournal, step string, spec stage[T], action func() (T, error)) (T, error) {
	var zero T
	if journal.StepComplete(step) {
		var previous T
		encoded, err := json.Marshal(journal.Result(step))
		valid := err == nil && decodeStrict(encoded, &previous) == nil
		if valid && (spec.postcondition == nil || spec.postcondition(previous)) {
			return previous, nil
		}
		if err := journal.FailStep(step, "The completed step no longer satisfies its appliance postcondition", true); err != nil {
			return zero, err
		}
		return zero, setupErrorf("Completed setup step %s no longer matches the appliance; explicit recovery is required", step)
	}
	if err := journal.StartStep(step); err != nil {
		return zero, err
	}
	result, err := action()
	if err != nil {
		if failErr := journal.FailStep(step, err.Error(), firstrunrule.ManualRecovery(step)); failErr != nil {
			return zero, errors.Join(err, failErr)
		}
		return zero, err
	}
	recorded, err := toAny(result)
	if err != nil {
		return zero, err
	}
	if err := journal.CompleteStep(step, recorded); err != nil {
		return zero, err
	}
	return result, nil
}

// verifyOrCreateDatabase opens or creates the KDBX. It never deletes an
// existing database: it refuses to replace one while the managed dataset may
// hold its key, and otherwise moves it aside.
func (s *Setup) verifyOrCreateDatabase(keepass secret.KeePassPassword, create bool, administratorPassword *secret.Secret) (string, error) {
	path, err := syspath.NewAbs(s.Cfg.KeepassDatabase)
	if err != nil {
		return "", setupErrorf("%v", err)
	}
	owner, err := syspath.NewAccount(s.localAdministratorUsername())
	if err != nil {
		return "", setupErrorf("%v", err)
	}
	database := &setupkp.Database{Path: path, Owner: owner, Progress: s.Stderr}
	if s.Cfg.KeepassKeyFile != "" {
		key, err := syspath.NewAbs(s.Cfg.KeepassKeyFile)
		if err != nil {
			return "", setupErrorf("%v", err)
		}
		database.KeyFile = &key
	}
	mode, dataset := setupkp.VerifyOnly, setupkp.DatasetUnencrypted
	if create {
		mode = setupkp.Create
		if s.managedDatasetEncrypted() {
			dataset = setupkp.DatasetEncrypted
		}
	}
	result, err := s.VerifyDatabase(database, mode, keepass, administratorPassword, dataset)
	if err != nil {
		return "", setupErrorf("%s", err.Error())
	}
	if result.Name != "created" && result.Name != "existing" {
		return "", setupErrorf("KeePass setup returned an unexpected result")
	}
	return result.Name, nil
}

// verifyJournalPasswordInputs binds a resumed journal to the passwords it
// started with. A journal may lack a usable verifier only before its first step.
func (s *Setup) verifyJournalPasswordInputs(plan *accountPlan, keepass secret.KeePassPassword) error {
	view, _, err := s.loadJournal()
	if err != nil {
		return err
	}
	if view == nil || view.Workflow != Workflow || view.Status == "complete" || view.Status == "cancelled" {
		return nil
	}
	if view.Verifier == nil {
		if !view.Started {
			return nil
		}
		return &opjournal.JournalError{Msg: "The interrupted first-run-v2 operation recorded no password verifier, so it cannot be resumed safely"}
	}
	matched, err := verifierMatches(*view.Verifier, plan, keepass)
	if err != nil {
		return err
	}
	if !matched {
		return &opjournal.JournalError{Msg: "The interrupted first-run-v2 operation was started with different passwords; " +
			"enter the same administrator and KeePassXC passwords as before"}
	}
	return nil
}

// reconcileVerifiedStorageRetry resumes a journal whose storage side effects
// completed but were not recorded. It returns the fingerprint to continue
// with, or "" when nothing was reconciled.
func (s *Setup) reconcileVerifiedStorageRetry(fingerprints []string, storage setupconfig.Storage, encrypt bool) (string, error) {
	storageVerified := s.storageReady(0)
	view, raw, err := s.loadJournal()
	if err != nil {
		return "", err
	}
	reconciledCreate := view != nil && view.Status == "reconciled" && view.StorageMutation == "create"
	if !storageVerified {
		if !reconciledCreate {
			return "", nil
		}
		pool, err := s.poolExists(defaultProbe)
		if err != nil {
			return "", err
		}
		if !pool {
			return "", nil
		}
	}
	if view == nil || len(fingerprints) == 0 {
		return "", nil
	}
	known := false
	for _, candidate := range fingerprints {
		known = known || candidate == view.Fingerprint
	}
	if !known {
		return "", &opjournal.JournalError{Msg: "A different first-run-v2 operation is incomplete; reconcile " + s.Cfg.JournalPath + " before retrying and do not delete it"}
	}
	primary := fingerprints[0]
	if view.Status == "manual-recovery-required" && view.CurrentStep != nil && *view.CurrentStep == firstrunrule.StepStorage && view.StorageMutation == "" {
		result, err := toAny(storageResult{
			Pool: s.Cfg.ZFSPool, Dataset: s.Cfg.ZFSDataset, Root: s.Cfg.ZFSRoot, CreationRequest: newCreationRequest(storage),
			CreatedPool: storage.CreatePool, CreatedDataset: true, Encrypted: encrypt, RecoveredAfterVerification: true,
		})
		if err != nil {
			return "", err
		}
		if _, err := opjournal.CompleteVerifiedRecoveryStep(s.Cfg.JournalPath, Workflow, view.Fingerprint, firstrunrule.StepStorage, result, primary); err != nil {
			return "", err
		}
		s.progress("verified the completed storage side effects and resumed the existing setup transaction")
		return primary, nil
	}
	storageCreated := view.HasStorageStep && view.StorageStepDone && view.StorageCreatedPool
	if view.Fingerprint != primary && (storageCreated || reconciledCreate) {
		raw["fingerprint"] = primary
		if err := (&opjournal.OperationJournal{Path: s.Cfg.JournalPath, Value: raw}).Save(); err != nil {
			return "", err
		}
		s.progress("updated the completed storage transaction for non-destructive retry")
		return primary, nil
	}
	return "", nil
}

func (s *Setup) configPathForJournal(config string) string {
	if absolutePath, err := filepath.Abs(config); err == nil {
		if resolved, err := filepath.EvalSymlinks(absolutePath); err == nil {
			return resolved
		}
		return absolutePath
	}
	return config
}

func (s *Setup) readKeepassPassword(fromStdin bool) (secret.Secret, error) {
	if fromStdin {
		return setupconfig.ReadSecretStdin(s.Stdin, "KeePass database password")
	}
	return s.Prompt("KeePass database password")
}

// firstRun is the state of one locked first-run attempt. Each phase method
// takes the handle its prerequisite returned, so the compiler enforces the
// order of the journaled phases.
type firstRun struct {
	s        *Setup
	args     FirstRunArgs
	config   *setupconfig.Config
	plan     *accountPlan
	journal  *opjournal.OperationJournal
	keepass  secret.KeePassPassword
	admin    administrator
	digest   PlanDigest
	approved setuprule.ApprovedDevices
	started  int64
}

func (s *Setup) firstRunLocked(args FirstRunArgs) (*setupReport, error) {
	if err := s.rejectCompletedFirstRun(); err != nil {
		return nil, err
	}
	if args.EncryptStorage && !s.Cfg.ZFSEncryption {
		return nil, setupErrorf("This system build does not include KeePassXC-backed ZFS encryption support")
	}
	config, err := s.readConfigSource(args.Config)
	if err != nil {
		return nil, err
	}
	reviewed, digest, err := s.requireConfirmedPlan(config, args.ConfirmPlanDigest)
	if err != nil {
		return nil, err
	}
	if args.Config != "-" {
		if err := nascommon.FsyncDirectory(filepath.Dir(args.Config)); err != nil {
			return nil, err
		}
	}
	release, err := s.maintainedSudoAuthorization()
	if err != nil {
		return nil, err
	}
	defer release()

	view, _, err := s.loadJournal()
	if err != nil {
		return nil, err
	}
	if storageInterrupted(summarize(view)) {
		return nil, setupErrorf("Setup stopped during storage mutation. %s", RecoveryGuidance)
	}
	check, err := s.validateStorageRequest(config.Storage, args.ConfirmStorageDevice, args.AllowDestructiveStorage)
	if err != nil {
		return nil, err
	}
	mutated := view != nil && firststartrule.Started(view.StorageMutation, view.HasStorageStep)
	approved, err := s.approveStorage(reviewed.Storage.Devices, check, config.Storage.CreatePool, args, mutated)
	if err != nil {
		return nil, err
	}
	if err := s.validateServiceRequest(config.Services); err != nil {
		return nil, err
	}
	plan, err := identityPlan(config)
	if err != nil {
		return nil, err
	}
	defer plan.destroyPasswords()
	var passwordSecret secret.Secret
	defer func() { passwordSecret.Destroy() }()
	started := s.Now().Unix()

	run := &firstRun{s: s, args: args, config: config, plan: plan, digest: digest, approved: approved, started: started}
	if args.KeepassPassword != nil {
		run.keepass = args.KeepassPassword.Password()
	} else if passwordSecret, err = s.readKeepassPassword(args.KeepassPasswordStdin); err != nil {
		return nil, err
	}
	if args.Administrator != nil {
		if run.admin, err = newAdministrator(*args.Administrator); err != nil {
			return nil, err
		}
	} else {
		configured := configuredAdministrator(plan)
		if configured == nil {
			return nil, setupErrorf("First-run administrator details are missing")
		}
		run.admin = *configured
	}
	local, err := run.admin.plan()
	if err != nil {
		return nil, err
	}
	includeLocalAdministrator(plan, local, run.admin.Password)
	if args.KeepassPassword == nil {
		strong, err := setupconfig.ValidateKeePassPasswordStrength(passwordSecret, &run.admin.Password)
		if err != nil {
			return nil, err
		}
		run.keepass = strong.Password()
	}

	fingerprint, err := s.setupFingerprint(config, args)
	if err != nil {
		return nil, err
	}
	retry := args
	retry.AllowDestructiveStorage = !args.AllowDestructiveStorage
	retryFingerprint, err := s.setupFingerprint(config, retry)
	if err != nil {
		return nil, err
	}
	if err := s.verifyJournalPasswordInputs(plan, run.keepass); err != nil {
		return nil, err
	}
	reconciled, err := s.reconcileVerifiedStorageRetry([]string{fingerprint, retryFingerprint}, config.Storage, args.EncryptStorage)
	if err != nil {
		return nil, err
	}
	if reconciled != "" {
		fingerprint = reconciled
	}
	run.journal, err = opjournal.Open(s.Cfg.JournalPath, Workflow, fingerprint, map[string]any{
		"configPath":     s.configPathForJournal(args.Config),
		"storagePool":    s.Cfg.ZFSPool.String(),
		"storageDataset": s.Cfg.ZFSDataset.String(),
		"planDigest":     digest.String(),
	})
	if err != nil {
		return nil, err
	}
	if _, present := run.journal.Value["passwordVerifier"].(map[string]any); !present {
		verifier, err := passwordVerifier(plan, run.keepass)
		if err != nil {
			return nil, err
		}
		recorded, err := toAny(verifier)
		if err != nil {
			return nil, err
		}
		run.journal.Value["passwordVerifier"] = recorded
		if err := run.journal.Save(); err != nil {
			return nil, err
		}
	}
	if err := s.consumeEnrollment(); err != nil {
		return nil, err
	}
	return run.execute()
}

// Phase handles. Each wraps its prerequisite so a phase can only be
// reached through the chain; the unexported fields prevent construction
// outside the phase methods.
type (
	databaseReady struct{ outcome string }
	secretsReady  struct{ databaseReady }
	storageReadyH struct {
		secretsReady
		stored storageResult
	}
	runtimeReady struct{ storageReadyH }
	adminReady   struct {
		runtimeReady
		user adminReport
	}
	identityDatabasesReady struct{ adminReady }
	authorityReady         struct{ identityDatabasesReady }
	servicesActive         struct{ authorityReady }
	identityBootstrapped   struct {
		servicesActive
		bootstrap json.RawMessage
	}
	runtimeTokenReady struct {
		identityBootstrapped
		token tokensInstalled
	}
	accountsApplied struct {
		runtimeTokenReady
		applied json.RawMessage
	}
	setupAppRetired   struct{ accountsApplied }
	bootstrapRetiredH struct{ setupAppRetired }
	linuxRetired      struct{ bootstrapRetiredH }
	sharesReady       struct {
		linuxRetired
		directories []string
	}
	syncthingDone struct {
		sharesReady
		synced json.RawMessage
	}
	policyApplied struct {
		syncthingDone
		services map[string]string
	}
	verified struct {
		policyApplied
		identity json.RawMessage
	}
	preflightDone struct {
		verified
		ran bool
	}
)

type passed struct {
	Passed bool `json:"passed"`
}
type initialized struct {
	Initialized bool `json:"initialized"`
}
type activated struct {
	Active bool `json:"active"`
}
type databaseResult struct {
	Result string `json:"result"`
}

func (r *firstRun) database() (databaseReady, error) {
	r.s.progress("verifying or creating the KeePassXC database")
	outcome, err := runStage(r.journal, firstrunrule.StepDatabase, stage[databaseResult]{postcondition: func(databaseResult) bool { return r.s.keepassDatabaseReady() }},
		func() (databaseResult, error) {
			name, err := r.s.verifyOrCreateDatabase(r.keepass, r.args.CreateDatabase, &r.admin.Password)
			return databaseResult{name}, err
		})
	return databaseReady{outcome.Result}, err
}

func (r *firstRun) secrets(prev databaseReady) (secretsReady, error) {
	r.s.progress("initializing machine and service secrets")
	if _, err := runStage(r.journal, firstrunrule.StepAuthority, stage[adopted]{}, func() (adopted, error) {
		return r.s.adoptBootstrapAuthentikAuthority(r.keepass)
	}); err != nil {
		return secretsReady{}, err
	}
	_, err := runStage(r.journal, firstrunrule.StepSecrets, stage[initialized]{}, func() (initialized, error) {
		init, err := r.s.coordinatedChild([]string{"nas-secrets", "init"})
		if err != nil {
			return initialized{}, err
		}
		payload := secret.Lines(r.keepass)
		_, err = r.s.runAdmin(init, RunOpts{Input: &payload})
		return initialized{err == nil}, err
	})
	return secretsReady{prev}, err
}

func (r *firstRun) storage(prev secretsReady) (storageReadyH, error) {
	r.s.progress("creating or validating managed ZFS storage")
	if !r.journal.StepComplete(firstrunrule.StepStorage) {
		metadata, ok := r.journal.Value["metadata"].(map[string]any)
		if !ok {
			return storageReadyH{}, setupErrorf("The first-run journal has no metadata to record the storage mutation in")
		}
		steps, _ := r.journal.Value["steps"].(map[string]any)
		_, stepStarted := steps[firstrunrule.StepStorage]
		recorded := ""
		if raw, set := metadata["storageMutation"]; set {
			// A value that is not a string is an intent this build does not
			// recognize; it still counts as recorded.
			if text, isText := raw.(string); isText && text != "" {
				recorded = text
			} else {
				recorded = "?"
			}
		}
		mutation := firststartrule.Mutation(len(r.approved.Devices()), recorded, stepStarted)
		if current, set := metadata["storageMutation"]; !set || current != mutation {
			metadata["storageMutation"] = mutation
			if err := r.journal.Save(); err != nil {
				return storageReadyH{}, err
			}
		}
	}
	result, err := runStage(r.journal, firstrunrule.StepStorage, stage[storageResult]{postcondition: func(storageResult) bool { return r.s.storageReady(0) }},
		func() (storageResult, error) {
			return r.s.setupStorage(r.config.Storage, r.keepass, r.args.EncryptStorage, r.approved)
		})
	return storageReadyH{prev, result}, err
}

func (r *firstRun) storageRuntime(prev storageReadyH) (runtimeReady, error) {
	_, err := runStage(r.journal, firstrunrule.StepRuntime, stage[runtimePrepared]{postcondition: func(runtimePrepared) bool { return r.s.storageRuntimeReady() }},
		func() (runtimePrepared, error) { return r.s.prepareStorageRuntime(r.keepass, r.args.EncryptStorage) })
	return runtimeReady{prev}, err
}

func (r *firstRun) localAdministrator(prev runtimeReady) (adminReady, error) {
	r.s.progress("creating the permanent ZFS-backed recovery administrator")
	user, err := runStage(r.journal, firstrunrule.StepAdministrator, stage[adminReport]{postcondition: func(a adminReport) bool { return r.s.localAdministratorReady(a.Username) }},
		func() (adminReport, error) {
			created, err := r.s.createLocalAdministrator(r.admin)
			if err != nil {
				return adminReport{}, err
			}
			return adminReport{created.Username, created.Name, created.Email}, nil
		})
	return adminReady{prev, user}, err
}

func (r *firstRun) identityDatabases(prev adminReady) (identityDatabasesReady, error) {
	r.s.progress("rebuilding permanent boot-side Authentik and PostgreSQL databases")
	_, err := runStage(r.journal, firstrunrule.StepIdentityDatabases, stage[regenerated]{postcondition: func(done regenerated) bool {
		if !done.Regenerated {
			return false
		}
		if info, err := os.Stat(r.s.Cfg.AuthentikEnvironment()); err != nil || !info.Mode().IsRegular() {
			return false
		}
		info, err := os.Stat(filepath.Join(r.s.Cfg.BootstrapRuntimeRoot, "postgresql"))
		return err == nil && info.IsDir()
	}}, func() (regenerated, error) { return r.s.regenerateBootIdentityDatabases(r.s.Cfg.BootstrapRuntimeRoot) })
	return identityDatabasesReady{prev}, err
}

func (r *firstRun) authority(prev identityDatabasesReady) (authorityReady, error) {
	_, err := runStage(r.journal, firstrunrule.StepPermanentAuthority, stage[adopted]{}, func() (adopted, error) {
		return r.s.adoptBootstrapAuthentikAuthority(r.keepass)
	})
	return authorityReady{prev}, err
}

func (r *firstRun) activation(prev authorityReady) (servicesActive, error) {
	r.s.progress("activating protected services")
	_, err := runStage(r.journal, firstrunrule.StepActivation, stage[activated]{postcondition: func(activated) bool { return r.s.setupIdentityStackReady() }},
		func() (activated, error) {
			activate, err := r.s.coordinatedChild([]string{"nas-secrets", "activate-setup-stdin"})
			if err != nil {
				return activated{}, err
			}
			payload := secret.Lines(r.keepass)
			_, err = r.s.runInteractivePrivileged(activate, RunOpts{Input: &payload})
			return activated{err == nil}, err
		})
	return servicesActive{prev}, err
}

func (r *firstRun) identityBootstrap(prev servicesActive) (identityBootstrapped, error) {
	r.s.progress("bootstrapping Authentik base identity roles")
	result, err := runStage(r.journal, firstrunrule.StepIdentityBootstrap, stage[json.RawMessage]{postcondition: func(json.RawMessage) bool {
		return r.s.identityCommandReady([]string{"nas-identity-sync", "status"})
	}}, func() (json.RawMessage, error) {
		command, err := r.s.coordinatedChild([]string{"nas-identity-sync", "bootstrap"})
		if err != nil {
			return nil, err
		}
		completed, err := r.s.runRoot(command, RunOpts{})
		if err != nil {
			return nil, err
		}
		return jsonObject(completed.Stdout)
	})
	return identityBootstrapped{prev, result}, err
}

func (r *firstRun) runtimeToken(prev identityBootstrapped) (runtimeTokenReady, error) {
	r.s.progress("creating the chosen Authentik administrator")
	result, err := runStage(r.journal, firstrunrule.StepToken, stage[tokensInstalled]{postcondition: func(tokensInstalled) bool {
		return r.s.identityCommandReady([]string{"nas-identity-sync", "verify-token"})
	}}, func() (tokensInstalled, error) { return r.s.installRuntimeIdentityToken(r.keepass) })
	return runtimeTokenReady{prev, result}, err
}

func (r *firstRun) accounts(prev runtimeTokenReady) (accountsApplied, error) {
	result, err := runStage(r.journal, firstrunrule.StepAccounts, stage[json.RawMessage]{postcondition: func(json.RawMessage) bool { return r.s.accountPlanReady(r.plan) }},
		func() (json.RawMessage, error) { return r.s.applyPlan(r.plan, r.args.ConfirmPasswordReapply) })
	return accountsApplied{prev, result}, err
}

func (r *firstRun) retireSetupApplication(prev accountsApplied) (setupAppRetired, error) {
	_, err := runStage(r.journal, firstrunrule.StepSetupApplication, stage[retirementProof]{postcondition: retirementProof.retired},
		func() (retirementProof, error) { return r.s.retireSetupApplication() })
	return setupAppRetired{prev}, err
}

func (r *firstRun) retireBootstrap(prev setupAppRetired) (bootstrapRetiredH, error) {
	_, err := runStage(r.journal, firstrunrule.StepBootstrapAuthority, stage[bootstrapRetired]{postcondition: func(b bootstrapRetired) bool { return b.BootstrapRetired }},
		func() (bootstrapRetired, error) {
			return r.s.retireBootstrapRuntime(r.s.Cfg.BootstrapRuntimeRoot, prev.user.Username, r.keepass)
		})
	return bootstrapRetiredH{prev}, err
}

func (r *firstRun) linuxRetirement(prev bootstrapRetiredH) (linuxRetired, error) {
	name := prev.user.Username
	_, err := runStage(r.journal, firstrunrule.StepBootstrapLinux, stage[adminState]{postcondition: func(adminState) bool {
		if r.s.localAdministratorUsername() != name.String() {
			return false
		}
		gone, err := r.s.runRoot([]string{"id", "--user", BootstrapAdminUser}, RunOpts{NoCheck: true})
		return err == nil && gone.ReturnCode != 0
	}}, func() (adminState, error) { return r.s.finalizeLocalAdministrator(name) })
	return linuxRetired{prev}, err
}

func (r *firstRun) shares(prev linuxRetired) (sharesReady, error) {
	r.s.progress("provisioning CopyParty-backed personal directories")
	accounts, err := shareAccountsOfConfig(r.config)
	if err != nil {
		return sharesReady{}, err
	}
	directories, err := runStage(r.journal, firstrunrule.StepShares, stage[[]string]{postcondition: func([]string) bool { return r.s.shareDirectoriesReady(accounts) }},
		func() ([]string, error) { return r.s.provisionShareDirectories(accounts) })
	return sharesReady{prev, directories}, err
}

func (r *firstRun) syncthing(prev sharesReady) (syncthingDone, error) {
	if !r.s.Cfg.SyncthingEnabled {
		return syncthingDone{sharesReady: prev}, nil
	}
	r.s.progress("reconciling Authentik-owned Syncthing folders and devices")
	result, err := runStage(r.journal, firstrunrule.StepSyncthing, stage[json.RawMessage]{}, r.s.syncSyncthingForSetup)
	return syncthingDone{prev, result}, err
}

func (r *firstRun) servicePolicy(prev syncthingDone) (policyApplied, error) {
	r.s.progress("applying Managed Services V2 lifecycle modes")
	services, err := runStage(r.journal, firstrunrule.StepPolicy, stage[map[string]string]{postcondition: func(map[string]string) bool { return r.s.servicePolicyReady(r.config.Services) }},
		func() (map[string]string, error) { return r.s.applyServices(r.config.Services) })
	return policyApplied{prev, services}, err
}

func (r *firstRun) verification(prev policyApplied) (verified, error) {
	r.s.progress("verifying storage and identity state")
	identity, err := runStage(r.journal, firstrunrule.StepVerification, stage[json.RawMessage]{postcondition: func(json.RawMessage) bool { return r.s.verificationReady() }},
		func() (json.RawMessage, error) {
			if _, err := r.s.runRoot([]string{"nas-zfs-mount-check"}, RunOpts{}); err != nil {
				return nil, err
			}
			completed, err := r.s.runRoot([]string{"nas-identity-sync", "status"}, RunOpts{})
			if err != nil {
				return nil, err
			}
			return jsonObject(completed.Stdout)
		})
	return verified{prev, identity}, err
}

func (r *firstRun) preflight(prev verified) (preflightDone, error) {
	_, ran := firstrunrule.FinalStatus(r.config.RunPreflight, r.args.SkipPreflight)
	if !ran {
		return preflightDone{prev, false}, nil
	}
	r.s.progress("running repository and host preflight validation")
	_, err := runStage(r.journal, firstrunrule.StepPreflight, stage[passed]{postcondition: func(passed) bool { return r.s.preflightReady() }},
		func() (passed, error) {
			_, err := r.s.run([]string{"nas-preflight"}, RunOpts{Env: InstalledPreflightEnv})
			return passed{err == nil}, err
		})
	return preflightDone{prev, true}, err
}

func (r *firstRun) finalState(prev preflightDone) (*setupReport, error) {
	if _, err := r.s.runRoot([]string{"systemctl", "reset-failed", "nas-health-alert@authentik-migrate.service.service"}, RunOpts{NoCheck: true}); err != nil {
		return nil, err
	}
	status, _ := firstrunrule.FinalStatus(r.config.RunPreflight, r.args.SkipPreflight)
	if !firstrunrule.Complete(r.completedSteps(), r.s.Cfg.SyncthingEnabled, prev.ran) {
		if err := r.journal.Fail("Setup cannot complete: a required step is not recorded complete", true); err != nil {
			return nil, err
		}
		return nil, setupErrorf("Setup cannot complete: a required step is not recorded complete")
	}
	completedAt := r.s.Now().Unix()
	report := setupReport{
		SchemaVersion: setupconfig.SchemaVersion, Status: status, PlanDigest: r.digest,
		CompletedAt: completedAt, DurationSeconds: completedAt - r.started,
		Database:           databaseReport{r.s.Cfg.KeepassDatabase, prev.outcome},
		LocalAdministrator: prev.user, Storage: prev.stored,
		IdentityBootstrap: prev.bootstrap, IdentityRuntimeToken: prev.token,
		Accounts: prev.applied, ShareDirectories: prev.directories, Syncthing: prev.synced,
		Services: prev.services, Identity: prev.identity, Preflight: prev.ran, Journal: r.s.Cfg.JournalPath,
	}
	recorded, err := toAny(report)
	if err != nil {
		return nil, err
	}
	// Persist the completed provisioning evidence before publishing state.json.
	r.journal.Value["pendingCompletion"] = naslog.Sanitize(recorded)
	if err := r.journal.Save(); err != nil {
		return nil, err
	}
	if _, err := runStage(r.journal, firstrunrule.StepFinal, stage[setupReport]{postcondition: r.s.setupStateMatches}, func() (setupReport, error) {
		return report, r.s.writeState(report)
	}); err != nil {
		return nil, err
	}
	if !r.s.setupStateMatches(report) {
		if err := r.journal.Fail("Final setup state could not be verified", true); err != nil {
			return nil, err
		}
		return nil, setupErrorf("Final setup state could not be verified")
	}
	delete(r.journal.Value, "pendingCompletion")
	if err := r.journal.Complete(recorded); err != nil {
		return nil, err
	}
	return &report, nil
}

// completedSteps lists the journaled steps recorded complete.
func (r *firstRun) completedSteps() []string {
	steps, _ := r.journal.Value["steps"].(map[string]any)
	done := []string{}
	for name := range steps {
		if r.journal.StepComplete(name) {
			done = append(done, name)
		}
	}
	return done
}

// execute runs the phases in order. The handle each returns is the only way
// to call the next one.
func (r *firstRun) execute() (*setupReport, error) {
	database, err := r.database()
	if err != nil {
		return nil, err
	}
	secrets, err := r.secrets(database)
	if err != nil {
		return nil, err
	}
	storage, err := r.storage(secrets)
	if err != nil {
		return nil, err
	}
	mounted, err := r.storageRuntime(storage)
	if err != nil {
		return nil, err
	}
	admin, err := r.localAdministrator(mounted)
	if err != nil {
		return nil, err
	}
	databases, err := r.identityDatabases(admin)
	if err != nil {
		return nil, err
	}
	authority, err := r.authority(databases)
	if err != nil {
		return nil, err
	}
	active, err := r.activation(authority)
	if err != nil {
		return nil, err
	}
	bootstrapped, err := r.identityBootstrap(active)
	if err != nil {
		return nil, err
	}
	token, err := r.runtimeToken(bootstrapped)
	if err != nil {
		return nil, err
	}
	accounts, err := r.accounts(token)
	if err != nil {
		return nil, err
	}
	retired, err := r.retireSetupApplication(accounts)
	if err != nil {
		return nil, err
	}
	bootstrapGone, err := r.retireBootstrap(retired)
	if err != nil {
		return nil, err
	}
	linux, err := r.linuxRetirement(bootstrapGone)
	if err != nil {
		return nil, err
	}
	shares, err := r.shares(linux)
	if err != nil {
		return nil, err
	}
	syncthing, err := r.syncthing(shares)
	if err != nil {
		return nil, err
	}
	policy, err := r.servicePolicy(syncthing)
	if err != nil {
		return nil, err
	}
	checked, err := r.verification(policy)
	if err != nil {
		return nil, err
	}
	preflight, err := r.preflight(checked)
	if err != nil {
		return nil, err
	}
	return r.finalState(preflight)
}

// writeState publishes the final state through root so the administrator
// process can still resume and finish its journal. The directory's
// wheel-group write bit follows the declared first-run authority policy.
func (s *Setup) writeState(report setupReport) error {
	encoded, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(bytes.TrimRight(encoded, "\n"), '\n')
	directory := filepath.Dir(s.Cfg.StatePath)
	if _, err := s.runRoot([]string{"install", "-d", "-m", "0770", "-o", "root", "-g", "wheel", directory}, RunOpts{}); err != nil {
		return err
	}
	temporary, err := os.CreateTemp("", "nas-setup-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	if _, err := temporary.Write(encoded); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	staged, err := os.CreateTemp(directory, ".first-run-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(staged.Name())
	if err := staged.Close(); err != nil {
		return err
	}
	if _, err := s.runRoot([]string{"install", "-m", "0640", "-o", "root", "-g", "wheel", temporary.Name(), staged.Name()}, RunOpts{}); err != nil {
		return err
	}
	file, err := os.Open(staged.Name())
	if err != nil {
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Rename(staged.Name(), s.Cfg.StatePath); err != nil {
		return err
	}
	return nascommon.FsyncDirectory(directory)
}

// FirstRun performs the idempotent first-time appliance setup.
func (s *Setup) FirstRun(args FirstRunArgs) (*setupReport, error) {
	// Fail closed before taking the lock when persisted state is unreadable
	// or corrupt. Only an absent state file means this is a genuine first run.
	if _, err := s.completedSetupReport(); err != nil {
		return nil, err
	}
	var result, recorded *setupReport
	err := s.Acquire("first-start-v2", OperationClasses, false, func() error {
		// Re-check under the lock: a pre-lock read can be stale, and the
		// inherited-coordination path validates a parent lock instead of
		// taking the flock itself.
		var err error
		if recorded, err = s.completedSetupReport(); err != nil {
			return err
		}
		restoreState := recorded == nil
		if recorded == nil {
			if recorded, err = s.completionFromJournal(); err != nil {
				return err
			}
		}
		switch firstrunrule.Resume(recorded != nil, recorded != nil && recorded.PlanDigest.Equal(args.ConfirmPlanDigest)) {
		case firstrunrule.Run:
			result, err = s.firstRunLocked(args)
			return err
		case firstrunrule.Finish:
			// The code after the switch restores state (if needed) and finishes the recorded run's journal.
		case firstrunrule.RefuseDifferent:
			return setupErrorf("Initial setup already completed with a different plan; reconcile the configuration before retrying")
		}
		if restoreState {
			if err := s.writeState(*recorded); err != nil {
				return err
			}
		}
		if err := s.finishInterruptedSetupJournal(recorded); err != nil {
			return err
		}
		result = recorded
		return nil
	})
	if err != nil {
		return nil, err
	}
	if result == nil {
		return nil, setupErrorf("First-run work finished without a completion report")
	}
	activationErr := s.activateProtectedServices()
	if activationErr != nil || recorded == nil {
		state := stateStatus{Status: result.Status, PlanDigest: result.PlanDigest.String(), CompletedAt: &result.CompletedAt}
		published := completionStatus(state, s.configPathForJournal(args.Config))
		if activationErr == nil {
			active := true
			published.ProtectedServicesActive = &active
		} else {
			published.Message = "Initial provisioning is complete. Protected service activation could not be confirmed."
		}
		if err := errors.Join(activationErr, s.publishFirstStartStatus(published)); err != nil {
			return nil, err
		}
		return result, nil
	}
	// Publish current configuration and authority health after recovery.
	if _, err := s.prepareFirstStart(args.Config); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Setup) protectedServicesActive() (bool, error) {
	active, err := s.runRootNoninteractive([]string{"systemctl", "is-active", "--quiet", "nas-protected-services.target"}, RunOpts{NoCheck: true})
	return active.ReturnCode == 0, err
}

func (s *Setup) activateProtectedServices() error {
	if _, err := s.runRoot([]string{"systemctl", "start", "nas-protected-services.target"}, RunOpts{}); err != nil {
		return err
	}
	active, err := s.protectedServicesActive()
	if err != nil {
		return err
	}
	if !active {
		return setupErrorf("Protected services did not become active after first-start released its locks")
	}
	return nil
}
