// Package apply compiles the desired state and publishes it as the selected generation.
package apply

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/TheDirepack/Nix-nas/go/internal/applyrule"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
	"github.com/TheDirepack/Nix-nas/go/internal/authentik"
	"github.com/TheDirepack/Nix-nas/go/internal/compiler"
	"github.com/TheDirepack/Nix-nas/go/internal/desiredstate"
	"github.com/TheDirepack/Nix-nas/go/internal/generation"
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

type Outputs struct {
	Effective, plan, caddy, portal, systemd, inventory, resticPaths, Firewalld string
}

func (output *Outputs) Paths() []*string {
	return []*string{&output.Effective, &output.plan, &output.caddy, &output.portal,
		&output.systemd, &output.inventory, &output.resticPaths, &output.Firewalld}
}

type Apply struct {
	compiler.Options
	Output                                           Outputs
	Caddy                                            projection.CaddyOptions
	Systemd                                          projection.Options
	Validators                                       projection.ValidationTools
	History, Git, budget, Group, VLANParent, LANZone string
	// PublicHost is the name of the appliance, with its port if it has one.
	PublicHost    string
	firewalld     bool
	SyncDirectory func(string) error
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

func Installed() Apply {
	return Apply{
		Options: compiler.InstalledOptions(),
		Output: Outputs{
			Effective:   cmp.Or(os.Getenv("NAS_V2_EFFECTIVE"), "/run/nas-control/effective.json"),
			plan:        cmp.Or(os.Getenv("NAS_V2_PLAN"), "/run/nas-control/plan.json"),
			caddy:       cmp.Or(os.Getenv("NAS_V2_CADDY"), "/run/nas-control/caddy-managed.conf"),
			portal:      cmp.Or(os.Getenv("NAS_V2_PORTAL"), "/run/nas-control/portal.json"),
			systemd:     cmp.Or(os.Getenv("NAS_V2_SYSTEMD"), "/run/nas-control/systemd"),
			inventory:   cmp.Or(os.Getenv("NAS_V2_BACKUP_INVENTORY"), "/run/nas-control/backup-resources.json"),
			resticPaths: cmp.Or(os.Getenv("NAS_V2_RESTIC_PATHS"), "/run/nas-control/restic-v2-paths"),
			Firewalld:   cmp.Or(os.Getenv("NAS_V2_FIREWALLD"), "/run/nas-control/firewalld"),
		},
		Caddy: projection.CaddyOptions{
			Executable:       absoluteTool(cmp.Or(os.Getenv("NAS_V2_CADDY_BIN"), "caddy")),
			Upstream:         cmp.Or(os.Getenv("NAS_V2_AUTHENTIK_UPSTREAM"), "127.0.0.1:1022"),
			AuthentikPath:    cmp.Or(os.Getenv("NAS_V2_AUTHENTIK_PATH"), "/identity/"),
			LanHost:          cmp.Or(os.Getenv("NAS_V2_LAN_HOST"), "nas.local"),
			IdentityRegistry: cmp.Or(os.Getenv("NAS_V2_IDENTITY_HEADERS"), "/etc/nas-control/identity-headers.json"),
			ProxyPolicy:      cmp.Or(os.Getenv("NAS_V2_PROXY_POLICY"), "/etc/nas-control/proxy-policy.caddy"),
		},
		Systemd: projection.Options{
			AppRoot:   cmp.Or(os.Getenv("NAS_V2_APP_ROOT"), "/var/lib/nas-control/apps"),
			Systemctl: absoluteTool(cmp.Or(os.Getenv("NAS_V2_SYSTEMCTL_BIN"), "systemctl")),
			Virsh:     absoluteTool(cmp.Or(os.Getenv("NAS_V2_VIRSH_BIN"), "virsh")),
			Podman:    absoluteTool(cmp.Or(os.Getenv("NAS_V2_PODMAN_BIN"), "podman")),
		},
		Validators: projection.ValidationTools{
			Analyzer: absoluteTool(cmp.Or(os.Getenv("NAS_V2_SYSTEMD_ANALYZE_BIN"), "systemd-analyze")),
			Quadlet:  os.Getenv("NAS_V2_QUADLET_GENERATOR_BIN"),
			Libvirt:  os.Getenv("NAS_V2_VIRT_XML_VALIDATE_BIN"),
		},
		History:    os.Getenv("NAS_V2_HISTORY_REPOSITORY"),
		Git:        cmp.Or(os.Getenv("NAS_V2_GIT_BIN"), "git"),
		budget:     os.Getenv("NAS_V2_APPLY_BUDGET"),
		VLANParent: os.Getenv("NAS_V2_VLAN_PARENT"),
		LANZone:    cmp.Or(os.Getenv("NAS_V2_LAN_ZONE"), "nas-lan"),
		firewalld:  os.Getenv("NAS_V2_FIREWALLD_ENABLED") == "1",
		PublicHost: os.Getenv("NAS_V2_PUBLIC_HOST"),

		SyncDirectory: nascommon.FsyncDirectory,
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

// Tolerate decides which applications may be left out. After a boot nothing
// runs yet, and one application that is broken must not stop the others. Later
// applies refuse a change that breaks an application, but still leave out the
// ones that the boot could not start.
func (options *Apply) Tolerate(applied *unitplan.State) appspec.Tolerate {
	options.Systemd.Skipped = map[string]string{}
	options.Systemd.Tolerated = func(id string) bool { return applied == nil || applied.Skipped[id] != "" }
	return func(id string, reason error) bool {
		if !options.Systemd.Tolerated(id) {
			return false
		}
		options.Systemd.Skipped[id] = reason.Error()
		return true
	}
}

func Compile(snapshot desiredstate.Snapshot, options compiler.Options, tolerate appspec.Tolerate) (effective, plan map[string]any, err error) {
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

// served is the state that opens something: an application that is left out
// counts as disabled there. Its port can belong to a service of the NAS now, and
// a route or a listener would lead to that service.
func served(effective map[string]any, skipped map[string]string) (map[string]any, error) {
	services, ok := effective["services"].(map[string]any)
	if !ok {
		return nil, errors.New("the compiled state has no applications")
	}
	served := maps.Clone(effective)
	services = maps.Clone(services)
	served["services"] = services
	for id := range skipped {
		service, ok := services[id].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("the compiled state does not have the application %q that is left out", id)
		}
		service = maps.Clone(service)
		service["enabled"] = false
		services[id] = service
	}
	return served, nil
}

func Files(ctx context.Context, options Apply, effective map[string]any) ([]rootedfs.File, error) {
	file, err := projection.JSONFile(options.Output.Effective, 0o640, effective)
	if err != nil {
		return nil, err
	}
	// An application that is left out must not stop the others because of its network.
	admitted, err := served(effective, options.Systemd.Skipped)
	if err != nil {
		return nil, err
	}
	bound, err := projection.BindVLANParent(admitted, options.VLANParent)
	if err != nil {
		return nil, err
	}
	var network appmodel.Network
	if err := json.Unmarshal(bound, &network); err != nil {
		return nil, err
	}
	firewall, err := network.RequiresFirewall()
	if err != nil {
		return nil, err
	}
	if firewall && !options.firewalld {
		return nil, errors.New("desired state requires V2 firewalld policy, but this apply transaction has no firewalld projection")
	}
	if bound, err = projection.BindVLANParent(effective, options.VLANParent); err != nil {
		return nil, err
	}
	systemdOptions := options.Systemd
	systemdOptions.Output = options.Output.systemd
	systemd, skipped, err := projection.SystemdFiles(ctx, bound, network, systemdOptions, options.Validators, options.firewalld)
	if err != nil {
		return nil, err
	}
	served, err := served(effective, skipped)
	if err != nil {
		return nil, err
	}
	exposed, err := json.Marshal(served)
	if err != nil {
		return nil, err
	}
	caddyOptions := options.Caddy
	caddyOptions.Output = options.Output.caddy
	caddy, err := projection.CaddyFile(ctx, exposed, caddyOptions)
	if err != nil {
		return nil, err
	}
	portal, err := projection.PortalFile(exposed, options.Output.portal)
	if err != nil {
		return nil, err
	}
	files := append([]rootedfs.File{file, caddy, portal}, systemd...)
	backup, err := projection.BackupFiles(file.Data, options.Systemd.AppRoot, options.Output.inventory, options.Output.resticPaths)
	if err != nil {
		return nil, err
	}
	files = append(files, backup...)
	if options.firewalld {
		var open appmodel.Network
		if err := json.Unmarshal(exposed, &open); err != nil {
			return nil, err
		}
		firewall, err := projection.FirewalldFiles(open, options.Output.Firewalld, options.LANZone)
		if err != nil {
			return nil, err
		}
		files = append(files, firewall...)
	}
	return files, nil
}

func (options Apply) publish(ctx context.Context, effective, plan map[string]any, revision, snapshotDigest string, stderr io.Writer) (err error) {
	root := filepath.Dir(options.Output.Effective)
	compatibility := map[string]string{}
	for _, path := range options.Output.Paths() {
		relative, err := filepath.Rel(root, *path)
		if err != nil || !filepath.IsLocal(relative) || relative == "." {
			return fmt.Errorf("generated runtime path must remain beneath %s: %s", root, *path)
		}
		compatibility[*path] = relative
	}
	signIns, ok := effective["derived"].(map[string]any)["signIns"].(map[string]appmodel.SignIn)
	if !ok {
		return errors.New("the compiled state does not name the sign-ins of its applications")
	}
	if err := authentik.WriteSignIns(signIns, appmodel.SignInDirectory); err != nil {
		return fmt.Errorf("write the sign-ins of the applications: %w", err)
	}
	storage, err := serviceStorageDirectories(effective, options.Systemd.AppRoot)
	if err != nil {
		return err
	}
	if err := rootedfs.PrepareStorage(ctx, options.Systemd.AppRoot, storage); err != nil {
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
	for _, target := range options.Output.Paths() {
		*target = filepath.Join(allocated, compatibility[*target])
	}
	files, err := Files(ctx, options, effective)
	if err != nil {
		return err
	}
	planFile, err := projection.JSONFile(options.Output.plan, 0o640, plan)
	if err != nil {
		return err
	}
	if err := rootedfs.Write(ctx, allocated, append(files, planFile)); err != nil {
		return err
	}
	publication := generation.Publication{Generation: allocated, Root: generations, Current: current,
		ExpectedRevision: revision, DesiredRevision: revision, ReaderGroup: options.Group, Compatibility: compatibility}
	checkAuthority := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		latest, err := desiredstate.Read(options.Spec)
		if err != nil {
			return err
		}
		if !applyrule.MatchesDesiredSnapshot(snapshotDigest, latest.Revision()) {
			return errors.New("desired state changed before generation selection")
		}
		return nil
	}
	if _, err := publication.PublishChecked(options.SyncDirectory, checkAuthority); outcome.IsCommitted(err) {
		// The generation is selected. Rolling it back would undo a valid apply,
		// and the next one repeats the sync.
		fmt.Fprintf(stderr, "V2 reconcile: warning: %v\n", err)
	} else if err != nil {
		return err
	}
	published = true
	if _, prune := generation.Prune(generations, current, 3); prune != nil {
		fmt.Fprintf(stderr, "V2 reconcile: post-publication prune deferred: %v\n", prune)
	}
	return nil
}

func (options Apply) Run(ctx context.Context, stderr io.Writer) (err error) {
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
	root := filepath.Dir(options.Output.Effective)
	reselected, err := generation.ReselectApplied(filepath.Join(root, "current"), filepath.Join(root, generation.AppliedLink), options.SyncDirectory)
	if reselected != "" {
		fmt.Fprintf(stderr, "V2 reconcile: an earlier apply did not finish; selected the last applied generation %s again\n", filepath.Base(reselected))
	}
	if err != nil {
		fmt.Fprintf(stderr, "V2 reconcile: warning: the last applied generation is not confirmed: %v\n", err)
	}
	applied, err := generation.ReadApplied(root)
	if err != nil {
		return err
	}
	effective, plan, err := Compile(snapshot, options.Options, options.Tolerate(applied))
	if err != nil {
		return err
	}

	versions := history.History{Authority: options.Spec, Repository: options.History, Git: options.Git}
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
	return options.publish(ctx, effective, plan, revision, snapshot.Revision(), stderr)
}
