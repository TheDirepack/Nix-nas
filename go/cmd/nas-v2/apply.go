package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
	"github.com/TheDirepack/Nix-nas/go/internal/generationrule"
	"github.com/TheDirepack/Nix-nas/go/internal/history"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
	"github.com/TheDirepack/Nix-nas/go/internal/projection"
	"github.com/TheDirepack/Nix-nas/go/internal/rootedfs"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
	"github.com/TheDirepack/Nix-nas/go/internal/unitplan"
)

type applyOutputs struct {
	effective, plan, caddy, portal, systemd, inventory, resticPaths, firewalld string
}

func (output *applyOutputs) paths() []*string {
	return []*string{&output.effective, &output.plan, &output.caddy, &output.portal,
		&output.systemd, &output.inventory, &output.resticPaths, &output.firewalld}
}

type managedApply struct {
	compiler.Options
	output                                           applyOutputs
	caddy                                            projection.CaddyOptions
	systemd                                          projection.Options
	validators                                       projection.ValidationTools
	history, git, budget, group, vlanParent, lanZone string
	firewalld                                        bool
	syncDirectory                                    func(string) error
}

func absoluteTool(path string) string {
	if filepath.IsAbs(path) || path == "" {
		return path
	}
	executable, err := exec.LookPath(path)
	if err != nil {
		return path
	}
	return executable
}

func defaultManagedApply() managedApply {
	return managedApply{
		Options: compiler.InstalledOptions(),
		output: applyOutputs{
			effective:   cmp.Or(os.Getenv("NAS_V2_EFFECTIVE"), "/run/nas-control/effective.json"),
			plan:        cmp.Or(os.Getenv("NAS_V2_PLAN"), "/run/nas-control/plan.json"),
			caddy:       cmp.Or(os.Getenv("NAS_V2_CADDY"), "/run/nas-control/caddy-managed.conf"),
			portal:      cmp.Or(os.Getenv("NAS_V2_PORTAL"), "/run/nas-control/portal.json"),
			systemd:     cmp.Or(os.Getenv("NAS_V2_SYSTEMD"), "/run/nas-control/systemd"),
			inventory:   cmp.Or(os.Getenv("NAS_V2_BACKUP_INVENTORY"), "/run/nas-control/backup-resources.json"),
			resticPaths: cmp.Or(os.Getenv("NAS_V2_RESTIC_PATHS"), "/run/nas-control/restic-v2-paths"),
			firewalld:   cmp.Or(os.Getenv("NAS_V2_FIREWALLD"), "/run/nas-control/firewalld"),
		},
		caddy: projection.CaddyOptions{
			Executable:       absoluteTool(cmp.Or(os.Getenv("NAS_V2_CADDY_BIN"), "caddy")),
			Upstream:         cmp.Or(os.Getenv("NAS_V2_AUTHENTIK_UPSTREAM"), "127.0.0.1:1022"),
			AuthentikPath:    cmp.Or(os.Getenv("NAS_V2_AUTHENTIK_PATH"), "/identity/"),
			LanHost:          cmp.Or(os.Getenv("NAS_V2_LAN_HOST"), "nas.local"),
			IdentityRegistry: cmp.Or(os.Getenv("NAS_V2_IDENTITY_HEADERS"), "/etc/nas-control/identity-headers.json"),
			ProxyPolicy:      cmp.Or(os.Getenv("NAS_V2_PROXY_POLICY"), "/etc/nas-control/proxy-policy.caddy"),
		},
		systemd: projection.Options{
			AppRoot:   cmp.Or(os.Getenv("NAS_V2_APP_ROOT"), "/var/lib/nas-control/apps"),
			Systemctl: absoluteTool(cmp.Or(os.Getenv("NAS_V2_SYSTEMCTL_BIN"), "systemctl")),
			Virsh:     absoluteTool(cmp.Or(os.Getenv("NAS_V2_VIRSH_BIN"), "virsh")),
			Podman:    absoluteTool(cmp.Or(os.Getenv("NAS_V2_PODMAN_BIN"), "podman")),
		},
		validators: projection.ValidationTools{
			Analyzer: absoluteTool(cmp.Or(os.Getenv("NAS_V2_SYSTEMD_ANALYZE_BIN"), "systemd-analyze")),
			Quadlet:  os.Getenv("NAS_V2_QUADLET_GENERATOR_BIN"),
			Libvirt:  os.Getenv("NAS_V2_VIRT_XML_VALIDATE_BIN"),
		},
		history:    os.Getenv("NAS_V2_HISTORY_REPOSITORY"),
		git:        cmp.Or(os.Getenv("NAS_V2_GIT_BIN"), "git"),
		budget:     os.Getenv("NAS_V2_APPLY_BUDGET"),
		vlanParent: os.Getenv("NAS_V2_VLAN_PARENT"),
		lanZone:    cmp.Or(os.Getenv("NAS_V2_LAN_ZONE"), "nas-lan"),
		firewalld:  os.Getenv("NAS_V2_FIREWALLD_ENABLED") == "1",

		syncDirectory: nascommon.FsyncDirectory,
	}
}

func checkBudgetRevision(revision, path string) error {
	if path == "" {
		return nil
	}
	var budget unitplan.Budget
	if err := statefile.ReadDescriptor(path, &budget); err != nil {
		return err
	}
	if budget.DesiredSHA256 != revision {
		return errors.New("desired state changed after apply budgeting; retry reconciliation")
	}
	return nil
}

// appliedStateName is the file next to the generated files that records what
// the last successful apply started.
const appliedStateName = "systemd-reconciled.json"

// readApplied returns the state of the last successful apply since the boot, or
// nil. The file is absent until the first one succeeds.
func (options managedApply) readApplied() (*unitplan.State, error) {
	var state unitplan.State
	raw, err := statefile.Decode(filepath.Join(filepath.Dir(options.output.effective), appliedStateName), false, &state)
	if err != nil || raw == nil {
		return nil, err
	}
	return &state, nil
}

// tolerate decides which applications may be left out. After a boot nothing
// runs yet, and one application that is broken must not stop the others. Later
// applies refuse a change that breaks an application, but still leave out the
// ones that the boot could not start.
func (options *managedApply) tolerate(applied *unitplan.State) appspec.Tolerate {
	options.systemd.Skipped = map[string]string{}
	options.systemd.Tolerated = func(id string) bool { return applied == nil || applied.Skipped[id] != "" }
	return func(id string, reason error) bool {
		if !options.systemd.Tolerated(id) {
			return false
		}
		options.systemd.Skipped[id] = reason.Error()
		return true
	}
}

func compileApplySnapshot(snapshot desiredstate.Snapshot, options compiler.Options, tolerate appspec.Tolerate) (effective, plan map[string]any, err error) {
	source, err := snapshot.Document()
	if err != nil {
		return nil, nil, err
	}
	effective, err = compiler.CompileAvailable(source, options, true, tolerate)
	if err != nil {
		return nil, nil, err
	}
	provenance := map[string]string{"desiredSha256": snapshot.Revision()}
	effective["provenance"] = provenance
	plan = appspec.Plan(effective)
	plan["provenance"] = provenance
	return effective, plan, nil
}

type storagePreparationService struct {
	Runtime struct {
		Type, Source string
	}
}

func addStorageDirectory(directories *[]string, seen map[string]bool, path string) {
	if !seen[path] {
		*directories = append(*directories, path)
		seen[path] = true
	}
}

func serviceStorageDirectories(effective map[string]any, root string) ([]string, error) {
	raw, err := json.Marshal(effective["services"])
	if err != nil {
		return nil, err
	}
	var services map[string]storagePreparationService
	if err := json.Unmarshal(raw, &services); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var directories []string
	var serviceIDs []string
	for id := range services {
		serviceIDs = append(serviceIDs, id)
	}
	slices.Sort(serviceIDs)
	for _, id := range serviceIDs {
		if !routerule.ValidID(id) {
			return nil, fmt.Errorf("invalid service storage directory identity %q", id)
		}
		service := services[id]
		app := filepath.Join(root, id)
		addStorageDirectory(&directories, seen, app)
		switch service.Runtime.Type {
		case "quadlet", "compose", "vm":
			if parent := filepath.Dir(service.Runtime.Source); rootedfs.Beneath(app, parent) {
				addStorageDirectory(&directories, seen, parent)
			}
		case "python":
			if rootedfs.Beneath(app, service.Runtime.Source) {
				addStorageDirectory(&directories, seen, service.Runtime.Source)
			}
		}
		switch service.Runtime.Type {
		case "oci", "python", "quadlet", "compose":
			addStorageDirectory(&directories, seen, filepath.Join(app, "containers"))
		case "vm":
			addStorageDirectory(&directories, seen, filepath.Join(app, "vms"))
		}
	}
	return directories, nil
}

func collectApplyFiles(ctx context.Context, options managedApply, effective map[string]any) ([]rootedfs.File, error) {
	file, err := projection.JSONFile(options.output.effective, 0o640, effective)
	if err != nil {
		return nil, err
	}
	files := []rootedfs.File{file}
	var network appmodel.Network
	if err := json.Unmarshal(file.Data, &network); err != nil {
		return nil, err
	}
	firewall, err := network.RequiresFirewall()
	if err != nil {
		return nil, err
	}
	if firewall && !options.firewalld {
		return nil, errors.New("desired state requires V2 firewalld policy, but this apply transaction has no firewalld projection")
	}
	caddyOptions := options.caddy
	caddyOptions.Output = options.output.caddy
	caddy, err := projection.CaddyFile(ctx, file.Data, caddyOptions)
	if err != nil {
		return nil, err
	}
	portal, err := projection.PortalFile(file.Data, options.output.portal)
	if err != nil {
		return nil, err
	}
	files = append(files, caddy, portal)

	bound, err := projection.BindVLANParent(effective, options.vlanParent)
	if err != nil {
		return nil, err
	}
	var boundNetwork appmodel.Network
	if err := json.Unmarshal(bound, &boundNetwork); err != nil {
		return nil, err
	}
	systemdOptions := options.systemd
	systemdOptions.Output = options.output.systemd
	systemd, err := projection.SystemdFiles(ctx, bound, boundNetwork, systemdOptions, options.validators, options.firewalld)
	if err != nil {
		return nil, err
	}
	files = append(files, systemd...)
	backup, err := projection.BackupFiles(file.Data, options.output.inventory, options.output.resticPaths)
	if err != nil {
		return nil, err
	}
	files = append(files, backup...)
	if options.firewalld {
		firewall, err := projection.FirewalldFiles(network, options.output.firewalld, options.lanZone)
		if err != nil {
			return nil, err
		}
		files = append(files, firewall...)
	}
	return files, nil
}

func (options managedApply) publish(ctx context.Context, effective, plan map[string]any, revision, snapshotDigest string, applied *unitplan.State, stderr io.Writer) (err error) {
	root := filepath.Dir(options.output.effective)
	compatibility := map[string]string{}
	for _, path := range options.output.paths() {
		relative, err := filepath.Rel(root, *path)
		if err != nil || !filepath.IsLocal(relative) || relative == "." {
			return fmt.Errorf("generated runtime path must remain beneath %s: %s", root, *path)
		}
		compatibility[*path] = relative
	}
	storage, err := serviceStorageDirectories(effective, options.systemd.AppRoot)
	if err != nil {
		return err
	}
	if err := rootedfs.PrepareStorage(ctx, options.systemd.AppRoot, storage); err != nil {
		return err
	}
	generations, current := filepath.Join(root, "generations"), filepath.Join(root, "current")
	allocated, err := generation.Reserve(generations, revision)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			if selected, _ := generation.Selected(current, false); selected != allocated {
				err = errors.Join(err, generation.Discard(allocated, current))
			}
		}
	}()
	for _, target := range options.output.paths() {
		*target = filepath.Join(allocated, compatibility[*target])
	}
	files, err := collectApplyFiles(ctx, options, effective)
	if err != nil {
		return err
	}
	planFile, err := projection.JSONFile(options.output.plan, 0o640, plan)
	if err != nil {
		return err
	}
	if err := rootedfs.Write(ctx, allocated, append(files, planFile)); err != nil {
		return err
	}
	publication := generation.Publication{Generation: allocated, Root: generations, Current: current,
		ExpectedRevision: revision, DesiredRevision: revision, ReaderGroup: options.group, Compatibility: compatibility}
	checkAuthority := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		latest, err := desiredstate.Read(options.Spec)
		if err != nil {
			return err
		}
		if !generationrule.MatchesDesiredSnapshot(snapshotDigest, latest.Revision()) {
			return errors.New("desired state changed before generation selection")
		}
		return nil
	}
	if _, err := publication.PublishChecked(options.syncDirectory, checkAuthority); outcome.IsCommitted(err) {
		// The generation is selected. Rolling it back would undo a valid apply,
		// and the next one repeats the sync.
		fmt.Fprintf(stderr, "V2 reconcile: warning: %v\n", err)
	} else if err != nil {
		return err
	}
	published = true
	keep := applied.GenerationsInUse(generations)
	if last, _ := generation.Selected(filepath.Join(root, generation.AppliedLink), false); last != "" {
		keep[filepath.Base(last)] = true
	}
	if _, prune := generation.Prune(generations, current, 3, keep); prune != nil {
		fmt.Fprintf(stderr, "V2 reconcile: post-publication prune deferred: %v\n", prune)
	}
	return nil
}

func (options managedApply) run(ctx context.Context, stderr io.Writer) (err error) {
	lock, err := desiredstate.Lock(options.Spec, -1)
	if err != nil {
		return err
	}
	defer statefile.CloseInto(&err, lock)
	snapshot, err := desiredstate.Read(options.Spec)
	if err != nil {
		return err
	}
	if len(snapshot.Ignored) != 0 {
		fmt.Fprintf(stderr, "V2 reconcile: ignored %s in %s; an application file is a regular file with a name like my-app.yaml\n", strings.Join(snapshot.Ignored, ", "), options.Spec)
	}
	if err := checkBudgetRevision(snapshot.Revision(), options.budget); err != nil {
		return err
	}
	root := filepath.Dir(options.output.effective)
	reselected, err := generation.ReselectApplied(filepath.Join(root, "current"), filepath.Join(root, generation.AppliedLink), options.syncDirectory)
	if reselected != "" {
		fmt.Fprintf(stderr, "V2 reconcile: an earlier apply did not finish; selected the last applied generation %s again\n", filepath.Base(reselected))
	}
	if err != nil {
		fmt.Fprintf(stderr, "V2 reconcile: warning: the last applied generation is not confirmed: %v\n", err)
	}
	applied, err := options.readApplied()
	if err != nil {
		return err
	}
	effective, plan, err := compileApplySnapshot(snapshot, options.Options, options.tolerate(applied))
	if err != nil {
		return err
	}

	versions := history.History{Authority: options.Spec, Repository: options.history, Git: options.git}
	if err := versions.EnsureRepository(ctx); err != nil {
		return err
	}
	if _, err := versions.Bootstrap(ctx); err != nil {
		return err
	}
	record, err := versions.RecordSnapshot(ctx, snapshot.Files, history.RecordMessage)
	if err != nil {
		return err
	}
	headValue := record["head"]
	revision, ok := headValue.(string)
	if !ok || !inputrule.Revision(revision) {
		return errors.New("Git history returned an invalid V2 desired revision")
	}
	plan["desiredRevision"] = revision
	return options.publish(ctx, effective, plan, revision, snapshot.Revision(), applied, stderr)
}

func runManagedApply(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	options := defaultManagedApply()
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.Spec, "spec", options.Spec, "desired V2 authority")
	flags.StringVar(&options.Schema, "schema", options.Schema, "V3 schema")
	flags.StringVar(&options.Platform, "platform", options.Platform, "platform capability inventory")
	flags.StringVar(&options.output.effective, "output", options.output.effective, "effective state output")
	flags.StringVar(&options.history, "history-repository", options.history, "Git history of the desired state")
	flags.StringVar(&options.git, "git-bin", options.git, "pinned Git executable")
	noPlatform := flags.Bool("no-platform", false, "compile without platform capabilities")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "nas-v2 apply takes only options")
		return 2
	}
	if *noPlatform {
		conflict := false
		flags.Visit(func(value *flag.Flag) { conflict = conflict || value.Name == "platform" })
		if conflict {
			fmt.Fprintln(stderr, "--platform and --no-platform are mutually exclusive")
			return 2
		}
		options.Platform = ""
	}
	if options.Platform == "" {
		fmt.Fprintln(stderr, "nas-v2 apply requires a platform capability inventory: without one every requiresCapabilities check is skipped")
		return 2
	}
	if options.history == "" {
		fmt.Fprintln(stderr, "nas-v2 apply requires a history repository")
		return 2
	}
	for _, path := range append(options.output.paths(), &options.Spec, &options.Schema, &options.systemd.AppRoot, &options.history) {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			fmt.Fprintf(stderr, "invalid V2 path: %v\n", err)
			return 2
		}
		*path = absolute
	}
	runner, err := os.Executable()
	if err == nil {
		options.systemd.Runner = cmp.Or(os.Getenv("NAS_V2_RUNNER_BIN"), runner)
		if group, defined := os.LookupEnv("NAS_V2_GENERATION_READER_GROUP"); defined {
			options.group = group
		} else {
			options.group = "caddy"
		}
		err = options.run(ctx, stderr)
	}
	if err != nil {
		fmt.Fprintf(stderr, "V2 reconcile failed: %v\n", err)
		return 1
	}
	if err := json.NewEncoder(stdout).Encode(map[string]any{"ok": true, "command": "apply", "spec": options.Spec}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
