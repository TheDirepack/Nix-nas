package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/v2apply"
	"github.com/TheDirepack/Nix-nas/go/internal/v2request"
	"github.com/TheDirepack/Nix-nas/go/internal/v2spec"
	"github.com/TheDirepack/Nix-nas/go/internal/v2store"
)

type applyOutputs struct {
	effective, plan, caddy, portal, systemd, inventory, resticPaths, firewalld string
}

func (output *applyOutputs) paths() []*string {
	return []*string{&output.effective, &output.plan, &output.caddy, &output.portal,
		&output.systemd, &output.inventory, &output.resticPaths, &output.firewalld}
}

type managedApply struct {
	offlineOptions
	output                                           applyOutputs
	caddy                                            caddyApplyOptions
	systemd                                          systemdProjectionOptions
	validators                                       systemdValidationTools
	history, git, budget, group, vlanParent, lanZone string
	firewalld, projections                           bool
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
		offlineOptions: initialOfflineOptions(),
		output: applyOutputs{
			effective:   environmentOr("NAS_V2_EFFECTIVE", "/run/nas-control/effective.json"),
			plan:        environmentOr("NAS_V2_PLAN", "/run/nas-control/plan.json"),
			caddy:       environmentOr("NAS_V2_CADDY", "/run/nas-control/caddy-managed.conf"),
			portal:      environmentOr("NAS_V2_PORTAL", "/run/nas-control/portal.json"),
			systemd:     environmentOr("NAS_V2_SYSTEMD", "/run/nas-control/systemd"),
			inventory:   environmentOr("NAS_V2_BACKUP_INVENTORY", "/run/nas-control/backup-resources.json"),
			resticPaths: environmentOr("NAS_V2_RESTIC_PATHS", "/run/nas-control/restic-v2-paths"),
			firewalld:   environmentOr("NAS_V2_FIREWALLD", "/run/nas-control/firewalld"),
		},
		caddy: caddyApplyOptions{
			executable:       absoluteTool(environmentOr("NAS_V2_CADDY_BIN", "caddy")),
			upstream:         environmentOr("NAS_V2_AUTHENTIK_UPSTREAM", "127.0.0.1:1022"),
			authentikPath:    environmentOr("NAS_V2_AUTHENTIK_PATH", "/identity/"),
			lanHost:          environmentOr("NAS_V2_LAN_HOST", "nas.local"),
			adminGroup:       environmentOr("NAS_IDENTITY_ADMIN_GROUP", "nas_admin"),
			identityRegistry: environmentOr("NAS_V2_IDENTITY_HEADERS", "/etc/nas-control/identity-headers.json"),
			probePolicy:      environmentOr("NAS_V2_PROBE_POLICY", "/etc/nas-control/proxy-probes.caddy"),
		},
		systemd: systemdProjectionOptions{
			appRoot:   environmentOr("NAS_V2_APP_ROOT", "/var/lib/nas-control/apps"),
			systemctl: absoluteTool(environmentOr("NAS_V2_SYSTEMCTL_BIN", "systemctl")),
			uv:        absoluteTool(environmentOr("NAS_V2_UV_BIN", "uv")),
			virsh:     absoluteTool(environmentOr("NAS_V2_VIRSH_BIN", "virsh")),
			compose: composeNativeTools{
				podman:   absoluteTool(environmentOr("NAS_V2_PODMAN_BIN", "podman")),
				provider: absoluteTool(environmentOr("NAS_V2_COMPOSE_PROVIDER_BIN", "podman-compose")),
				podlet:   absoluteTool(environmentOr("NAS_V2_PODLET_BIN", "podlet")),
			},
		},
		validators: systemdValidationTools{
			analyzer: absoluteTool(environmentOr("NAS_V2_SYSTEMD_ANALYZE_BIN", "systemd-analyze")),
			quadlet:  os.Getenv("NAS_V2_QUADLET_GENERATOR_BIN"),
			libvirt:  os.Getenv("NAS_V2_VIRT_XML_VALIDATE_BIN"),
		},
		history:     os.Getenv("NAS_V2_HISTORY_REPOSITORY"),
		git:         environmentOr("NAS_V2_GIT_BIN", "git"),
		budget:      os.Getenv("NAS_V2_APPLY_BUDGET"),
		vlanParent:  os.Getenv("NAS_V2_VLAN_PARENT"),
		lanZone:     environmentOr("NAS_V2_LAN_ZONE", "nas-lan"),
		firewalld:   os.Getenv("NAS_V2_FIREWALLD_ENABLED") == "1",
		projections: true,
	}
}

// applyRoots lists the directories the apply worker may write beneath. The
// worker refuses every destination outside them.
func (options managedApply) applyRoots() []string {
	roots := []string{
		options.systemd.appRoot,
		options.output.systemd,
		options.output.firewalld,
	}
	for _, path := range []string{
		options.output.effective, options.output.plan, options.output.caddy, options.output.portal,
		options.output.inventory, options.output.resticPaths,
	} {
		roots = append( /*@ perm(1/2), @*/ roots, filepath.Dir(path))
	}
	return roots
}

func checkBudgetRevision(revision, path string) error {
	if path == "" {
		return nil
	}
	var budget /*@@@*/ applyBudget
	if err := readDescriptor(path, &budget); err != nil {
		return err
	}
	if budget.DesiredSHA256 != revision {
		return errors.New("desired state changed after apply budgeting; retry reconciliation")
	}
	return nil
}

func compileApplySnapshot(snapshot v2store.Snapshot, options offlineOptions) (effective, plan map[string]any, err error) {
	source, err := snapshot.Document()
	if err != nil {
		return nil, nil, err
	}
	effective, err = compileDocument(source, options, true)
	if err != nil {
		return nil, nil, err
	}
	provenance := map[string]string{"desiredSha256": snapshot.Revision()}
	effective["provenance"] = provenance
	plan = v2spec.Plan(effective)
	plan["provenance"] = provenance
	return effective, plan, nil
}

type storagePreparationService struct {
	Runtime struct {
		Type, Source string
		Dependencies struct{ RequirementsFile string }
		Entrypoint   struct{ Script string }
	}
}

func addStorageDirectory(directories *[]string, seen map[string]bool, path string) {
	if !seen[path] {
		*directories = append( /*@ perm(1/2), @*/ *directories, path)
		seen[path] = true
	}
}

func serviceStorageDirectories(effective map[string]any, root string) ([]string, error) {
	raw, err := json.Marshal(effective["services"])
	if err != nil {
		return nil, err
	}
	var services /*@@@*/ map[string]storagePreparationService
	if err := json.Unmarshal(raw, &services); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var directories /*@@@*/ []string
	var serviceIDs []string
	for id := range services {
		serviceIDs = append( /*@ perm(1/2), @*/ serviceIDs, id)
	}
	slices.Sort(serviceIDs)
	for _, id := range serviceIDs {
		if !v2ServiceID.MatchString(id) {
			return nil, fmt.Errorf("invalid service storage directory identity %q", id)
		}
		service := services[id]
		app := filepath.Join(root, id)
		addStorageDirectory(&directories, seen, app)
		switch service.Runtime.Type {
		case "quadlet", "compose", "vm":
			if parent := filepath.Dir(service.Runtime.Source); beneathPath(app, parent) {
				addStorageDirectory(&directories, seen, parent)
			}
		case "python":
			for _, source := range []string{service.Runtime.Dependencies.RequirementsFile, service.Runtime.Entrypoint.Script} {
				if parent := filepath.Dir(source); beneathPath(app, parent) {
					addStorageDirectory(&directories, seen, parent)
				}
			}
		}
		switch service.Runtime.Type {
		case "oci", "quadlet", "compose":
			addStorageDirectory(&directories, seen, filepath.Join(app, "containers"))
		case "vm":
			addStorageDirectory(&directories, seen, filepath.Join(app, "vms"))
		}
	}
	return directories, nil
}

func collectApplyFiles(ctx context.Context, options managedApply, effective map[string]any) ([]v2apply.File, error) {
	file, err := projectionJSONFile(options.output.effective, 0o640, effective)
	if err != nil {
		return nil, err
	}
	files := []v2apply.File{file}
	var network /*@@@*/ networkEffective
	if err := json.Unmarshal(file.Data, &network); err != nil {
		return nil, err
	}
	firewall, err := network.requiresFirewall()
	if err != nil {
		return nil, err
	}
	if firewall && !options.firewalld {
		return nil, errors.New("desired state requires V2 firewalld policy, but this apply transaction has no firewalld projection")
	}
	if !options.projections {
		return files, nil
	}
	caddyOptions := options.caddy
	caddyOptions.output = options.output.caddy
	caddy, err := applyCaddyProjection(ctx, file.Data, caddyOptions)
	if err != nil {
		return nil, err
	}
	portal, err := applyPortalProjection(file.Data, options.output.portal, options.caddy.adminGroup)
	if err != nil {
		return nil, err
	}
	files = append( /*@ perm(1/2), @*/ files, caddy, portal)

	bound, err := bindVLANParent(effective, options.vlanParent)
	if err != nil {
		return nil, err
	}
	var boundNetwork /*@@@*/ networkEffective
	if err := json.Unmarshal(bound, &boundNetwork); err != nil {
		return nil, err
	}
	systemdOptions := options.systemd
	systemdOptions.output = options.output.systemd
	systemd, err := applySystemdProjection(ctx, bound, boundNetwork, systemdOptions, options.validators, options.firewalld)
	if err != nil {
		return nil, err
	}
	files = append( /*@ perm(1/2), @*/ files, systemd...)
	backup, err := applyBackupProjection(file.Data, options.output.inventory, options.output.resticPaths)
	if err != nil {
		return nil, err
	}
	files = append( /*@ perm(1/2), @*/ files, backup...)
	if options.firewalld {
		firewall, err := applyFirewalldProjection(network, options.output.firewalld, options.lanZone)
		if err != nil {
			return nil, err
		}
		files = append( /*@ perm(1/2), @*/ files, firewall...)
	}
	return files, nil
}

func staleProjectionName(relative string) bool {
	path := strings.Split(filepath.ToSlash(relative), "/")
	for _, parent := range path[:len(path)-1] {
		switch parent {
		case "units", "descriptors", "networks", "policies", "zones", "quadlet", "compose", "vm":
			return true
		}
	}
	if strings.HasPrefix(filepath.Base(relative), "nas-v2-") {
		return true
	}
	switch filepath.Ext(relative) {
	case ".service", ".timer", ".target", ".path", ".network", ".container", ".json":
		return true
	default:
		return false
	}
}

func applyStaleProjection(root string, current map[string]bool) ([]string, error) {
	// @ share current, root
	var stale /*@@@*/ []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if path == root || !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected non-regular entry in V2 projection root: %s", path)
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if !current[path] && staleProjectionName(relative) {
			stale = append( /*@ perm(1/2), @*/ stale, path)
		}
		return nil
	})
	return stale, err
}

func projectionFileChanged(candidate v2apply.File) (bool, error) {
	info, err := os.Lstat(candidate.Path)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("unexpected non-regular projection destination: %s", candidate.Path)
	}
	if info.Mode().Perm() != candidate.Mode.Perm() || info.Size() != int64(len(candidate.Data)) {
		return true, nil
	}
	raw, err := readReconcileFile(candidate.Path, true)
	return !bytes.Equal(raw, candidate.Data), err
}

func applyProjectionBundle(ctx context.Context, options managedApply, effective, plan map[string]any, unpublished bool) error {
	// @ share options
	dirs, err := serviceStorageDirectories(effective, options.systemd.appRoot)
	if err != nil {
		return err
	}
	if err := v2apply.PrepareStorageIn(ctx, options.systemd.appRoot, dirs); err != nil {
		return err
	}
	files, err := collectApplyFiles(ctx, options, effective)
	if err != nil {
		return err
	}
	request := v2apply.Request{Files: files, Unpublished: unpublished, Roots: options.applyRoots()}
	changed := reconcileSet{}
	for _, file := range files {
		if unpublished {
			changed[file.Path] = true
			continue
		}
		differs, err := projectionFileChanged(file)
		if err != nil {
			return err
		}
		if differs {
			changed[file.Path] = true
		}
	}
	if !unpublished && options.projections {
		current := map[string]bool{}
		for _, file := range files {
			current[file.Path] = true
		}
		request.Remove, err = applyStaleProjection(options.output.systemd, current)
		if err != nil {
			return err
		}
		for _, path := range request.Remove {
			changed[path] = true
		}
	}
	if unpublished {
		changed[options.output.plan] = true
	}
	plan["changedFiles"] = changed.sorted()
	publishedPlan, err := projectionJSONFile(options.output.plan, 0o640, plan)
	if err != nil {
		return err
	}
	if !unpublished {
		differs, err := projectionFileChanged(publishedPlan)
		if err != nil {
			return err
		}
		if differs {
			changed[options.output.plan] = true
			plan["changedFiles"] = changed.sorted()
			withPlan, err := projectionJSONFile(options.output.plan, 0o640, plan)
			if err != nil {
				return err
			}
			differs, err := projectionFileChanged(withPlan)
			if err != nil {
				return err
			}
			if differs {
				publishedPlan = withPlan
			} else {
				plan["changedFiles"] = changed.without(reconcileSet{options.output.plan: true}).sorted()
			}
		}
	}
	request.Files = append( /*@ perm(1/2), @*/ request.Files, publishedPlan)
	request.Changed = changed.sorted()
	return v2apply.Run(ctx, request)
}

func (options managedApply) publish(ctx context.Context, effective, plan map[string]any, revision, snapshotDigest string, stderr io.Writer) (err error) {
	// @ share ctx, options, snapshotDigest, err
	root := filepath.Dir(options.output.effective)
	compatibility := map[string]string{}
	for _, path := range options.output.paths() {
		relative, err := filepath.Rel(root, *path)
		if err != nil || !filepath.IsLocal(relative) || relative == "." {
			return fmt.Errorf("generated runtime path must remain beneath %s: %s", root, *path)
		}
		compatibility[*path] = relative
	}
	if !options.projections {
		return errors.New("history publication requires complete runtime projections")
	}
	generations, current /*@@@*/ := filepath.Join(root, "generations"), filepath.Join(root, "current")
	allocated /*@@@*/, err := reserveGeneration(generations, revision)
	if err != nil {
		return err
	}
	published /*@@@*/ := false
	defer func /*@ discardUnpublished @*/ () {
		if !published {
			if selected, _ := selectedGeneration(current, false); selected != allocated {
				err = errors.Join(err, discardGeneration(allocated, current))
			}
		}
	}() /*@ as discardUnpublished @*/
	for _, target := range options.output.paths() {
		*target = filepath.Join(allocated, compatibility[*target])
	}
	if err := applyProjectionBundle(ctx, options, effective, plan, true); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	publication := generationPublication{Generation: allocated, Root: generations, Current: current,
		ExpectedRevision: revision, DesiredRevision: revision, ReaderGroup: options.group, Compatibility: compatibility}
	checkAuthority := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		latest, err := v2store.Read(options.spec)
		if err != nil {
			return err
		}
		if !v2request.MatchesDesiredSnapshot(snapshotDigest, latest.Revision()) {
			return errors.New("desired state changed before generation selection")
		}
		return nil
	}
	if _, err := publication.publishChecked(syncArtifactDirectory, checkAuthority); err != nil {
		return err
	}
	published = true
	if _, prune := pruneGenerations(generations, current, 3); prune != nil {
		fmt.Fprintf(stderr, "V2 reconcile: post-publication prune deferred: %v\n", prune)
	}
	return nil
}

func (options managedApply) run(ctx context.Context, stderr io.Writer) (err error) {
	// @ share err
	lock /*@@@*/, err := v2store.Lock(options.spec, -1)
	if err != nil {
		return err
	}
	defer closeInto(&err, lock)
	snapshot, err := v2store.Read(options.spec)
	if err != nil {
		return err
	}
	if err := checkBudgetRevision(snapshot.Revision(), options.budget); err != nil {
		return err
	}
	effective, plan, err := compileApplySnapshot(snapshot, options.offlineOptions)
	if err != nil {
		return err
	}
	if options.history == "" {
		return applyProjectionBundle(ctx, options, effective, plan, false)
	}

	history := desiredHistory{authority: options.spec, repository: options.history, git: options.git}
	if err := history.ensureRepository(ctx); err != nil {
		return err
	}
	if _, err := history.bootstrap(ctx); err != nil {
		return err
	}
	record, err := history.recordSnapshot(ctx, snapshot.Files, recordMessage)
	if err != nil {
		return err
	}
	headValue := record["head"]
	revision, ok := headValue.(string)
	if !ok || !generationRevision.MatchString(revision) {
		return errors.New("Git history returned an invalid V2 desired revision")
	}
	plan["desiredRevision"] = revision
	return options.publish(ctx, effective, plan, revision, snapshot.Revision(), stderr)
}

func runManagedApply(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	options /*@@@*/ := defaultManagedApply()
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&options.spec, "spec", options.spec, "desired V2 authority")
	flags.StringVar(&options.schema, "schema", options.schema, "V3 schema")
	flags.StringVar(&options.platform, "platform", options.platform, "platform capability inventory")
	flags.StringVar(&options.output.effective, "output", options.output.effective, "effective state output")
	flags.StringVar(&options.history, "history-repository", options.history, "enable immutable generations and Git history")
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
		conflict /*@@@*/ := false
		flags.Visit(func(value *flag.Flag) { conflict = conflict || value.Name == "platform" })
		if conflict {
			fmt.Fprintln(stderr, "--platform and --no-platform are mutually exclusive")
			return 2
		}
		options.platform = ""
	}
	if options.platform == "" {
		fmt.Fprintln(stderr, "nas-v2 apply requires a platform capability inventory: without one every requiresCapabilities check is skipped")
		return 2
	}
	paths := append( /*@ perm(1/2), @*/ options.output.paths(), &options.spec, &options.schema, &options.systemd.appRoot)
	if options.history != "" {
		paths = append( /*@ perm(1/2), @*/ paths, &options.history)
	}
	for _, path := range paths {
		absolute, err := filepath.Abs(*path)
		if err != nil {
			fmt.Fprintf(stderr, "invalid V2 path: %v\n", err)
			return 2
		}
		*path = absolute
	}
	runner, err := os.Executable()
	if err == nil {
		options.systemd.runner = runner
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
	if err := json.NewEncoder(stdout).Encode(map[string]any{"ok": true, "command": "apply", "spec": options.spec}); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
