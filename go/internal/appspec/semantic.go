package appspec

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/appmodel"
	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/claimrule"
	"github.com/TheDirepack/Nix-nas/go/internal/firewallrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
	"github.com/TheDirepack/Nix-nas/go/internal/workloadrule"
)

const (
	AppRoot        = "/var/lib/nas-control/apps"
	credentialRoot = "/run/nas-secrets" // #nosec G101 -- runtime directory, no credential material
)

func policyError(code, location, message string) error {
	return documentError(code, location, errors.New(message))
}

func pathError(fault claimrule.PathFault, location string) error {
	switch fault {
	case claimrule.PathOK, claimrule.PathOutside: // containment is decided by the callers
	case claimrule.PathControl:
		return policyError("unsafe-path", location, "path contains a forbidden control character")
	case claimrule.PathRelative:
		return documentError("unsafe-path", location, syspath.ErrNotAbsolute)
	case claimrule.PathUnclean:
		return documentError("unsafe-path", location, syspath.ErrUnclean)
	}
	return nil
}

func absolutePath(value, location string) (string, error) {
	if err := pathError(claimrule.Path(value), location); err != nil {
		return "", err
	}
	return value, nil
}

func beneath(root, path string) bool {
	return claimrule.Beneath(root, path)
}

// ResolveExisting resolves existing ancestors, leaving a missing suffix lexical.
func ResolveExisting(path string) (string, error) {
	prefix := path
	for {
		_, err := os.Lstat(prefix)
		if err == nil {
			resolved, err := filepath.EvalSymlinks(prefix)
			if err != nil {
				return "", err
			}
			return filepath.Join(resolved, strings.TrimPrefix(path, prefix)), nil
		}
		if !errors.Is(err, os.ErrNotExist) || prefix == "/" {
			return "", err
		}
		prefix = filepath.Dir(prefix)
	}
}

func checkHostPath(root, value, location string) error {
	fault := claimrule.Contained(root, value)
	if fault == claimrule.PathOutside {
		return documentError("path-containment", location, fmt.Errorf("path must be beneath %s", root))
	}
	if err := pathError(fault, location); err != nil {
		return err
	}
	path := value
	resolvedRoot, err := ResolveExisting(root)
	if err != nil {
		return documentError("symlink-escape", location, err)
	}
	resolvedPath, err := ResolveExisting(path)
	if err != nil {
		return documentError("symlink-escape", location, err)
	}
	if !beneath(resolvedRoot, resolvedPath) {
		return documentError("symlink-escape", location, fmt.Errorf("path resolves outside %s", root))
	}
	return nil
}

// protectedRoots hold the operating system, the secrets and the authority of
// the control plane. A workload that can write there is root.
var protectedRoots = []string{
	"/boot", "/dev", "/etc", "/nix", "/proc", "/root", "/run", "/sys", "/usr", "/bin",
	"/var/lib", "/var/log", "/var/lib/authentik", "/var/lib/caddy", "/var/lib/containers", "/var/lib/libvirt", "/var/lib/nixos",
	"/var/lib/nas-backup", "/var/lib/nas-control", "/var/lib/nas-control-plane", "/var/lib/nas-secrets",
	"/var/lib/nas-setup", "/var/lib/nas-update", "/var/lib/postgresql", "/var/lib/systemd",
	"/var/lib/nas-storage", "/var/lib/nas-audit", "/var/lib/nas-updates", "/var/lib/nas-firewall",
	"/var/lib/NetworkManager", "/var/lib/firewalld", "/var/lib/nas-identity-sync", "/var/lib/nas-lan-management",
}

// dumpRoot is the default nas.backup.stagingPath. An application writes the dump
// for a native-dump backup into a directory of its own below it.
const dumpRoot = "/var/lib/nas-backup/staging"

// StoragePaths comes from the appliance inventory, never the application document.
type StoragePaths struct {
	BackupStaging string `json:"backupStaging,omitempty"`
	VMImages      string `json:"vmImages,omitempty"`
}

func (paths StoragePaths) vmRoots() []string {
	roots := []string{"/var/lib/libvirt/images", "/tank/virtual-machines"}
	if paths.VMImages != "" && !slices.Contains(roots, paths.VMImages) {
		roots = append([]string{paths.VMImages}, roots...)
	}
	return roots
}

func (paths StoragePaths) stagingRoot() string {
	if paths.BackupStaging != "" {
		return paths.BackupStaging
	}
	return dumpRoot
}

func (paths StoragePaths) Validate() error {
	for _, path := range []string{paths.BackupStaging, paths.VMImages} {
		if path != "" {
			if _, err := syspath.NewAbs(path); err != nil || path == "/" {
				return fmt.Errorf("platform storage root %q must be a clean absolute non-root path", path)
			}
		}
	}
	return nil
}

// CheckWorkloadPath refuses host paths that overlap protected appliance storage.
func (paths StoragePaths) CheckWorkloadPath(path string) error {
	return paths.checkWorkloadPath(path, nil)
}

// CheckVMPath confines paths into a VM image tree to the guest's own directory.
func (paths StoragePaths) CheckVMPath(id, path string) error {
	resolved, err := ResolveExisting(path)
	if err != nil {
		return err
	}
	for _, root := range paths.vmRoots() {
		absolute, err := ResolveExisting(root)
		if err != nil {
			return err
		}
		if !beneath(root, path) && !beneath(absolute, resolved) {
			continue
		}
		owner, resolvedOwner := filepath.Join(root, id), filepath.Join(absolute, id)
		if path == owner || resolved == resolvedOwner || !beneath(owner, path) || !beneath(resolvedOwner, resolved) {
			return fmt.Errorf("VM image path %q must be inside %s", path, owner)
		}
		protected := slices.Concat(protectedRoots, []string{dumpRoot, paths.stagingRoot()})
		protected = slices.DeleteFunc(protected, func(candidate string) bool {
			return candidate == "/var/lib" && root != candidate ||
				candidate == "/var/lib/libvirt" && root == "/var/lib/libvirt/images"
		})
		return checkProtectedRoots(path, resolved, protected)
	}
	return paths.CheckWorkloadPath(path)
}

func (paths StoragePaths) checkWorkloadPath(path string, dumpNames []string) error {
	if _, err := syspath.NewAbs(path); err != nil {
		return err
	}
	resolved, err := ResolveExisting(path)
	if err != nil {
		return err
	}
	stage, name := paths.stagingRoot(), filepath.Base(path)
	artifact := path == resolved && filepath.Dir(path) == stage && routerule.ValidID(name) &&
		!backuprule.ReservedStagingName(name) && slices.Contains(dumpNames, name)
	stagingRoots := []string{dumpRoot, stage}
	if artifact {
		stagingRoots = nil
		if stage != dumpRoot {
			stagingRoots = []string{dumpRoot}
		}
	}
	roots := slices.Concat(protectedRoots, paths.vmRoots(), stagingRoots)
	if artifact {
		roots = slices.DeleteFunc(roots, func(root string) bool {
			return root == "/var/lib" && stage != "/var/lib" || root == "/var/lib/nas-backup" && stage == dumpRoot
		})
	}
	return checkProtectedRoots(path, resolved, roots)
}

func checkProtectedRoots(path, resolved string, roots []string) error {
	all := slices.Clone(roots)
	for _, root := range roots {
		target, err := ResolveExisting(root)
		if err != nil {
			return err
		}
		all = append(all, target)
	}
	for _, name := range []string{path, resolved} {
		if i := claimrule.Protected(all, name); i >= 0 {
			return fmt.Errorf("path %s gives access to %s, which the appliance owns", path, all[i])
		}
	}
	return nil
}

func validateResources(resources, credentials object) error {
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		resource := resources[id].(object)
		location := "$.storageResources." + id
		if _, err := absolutePath(resource["path"].(string), location+".path"); err != nil {
			return err
		}
		template, defined := resource["pathTemplate"].(string)
		if defined {
			if _, err := absolutePath(template, location+".pathTemplate"); err != nil {
				return err
			}
		}
		scope, _ := resource["scope"].(string)
		stateClass, _ := resource["stateClass"].(string)
		backup := resource["backup"].(object)
		consistency, _ := backup["consistency"].(string)
		switch workloadrule.Resource(scope, template, stateClass, backup["enabled"] == true, consistency, resource["dataset"] != nil) {
		case workloadrule.ResourceOK: // the resource is accepted
		case workloadrule.ResourceTemplate:
			return policyError("storage-template", location+".pathTemplate", "scoped storage requires a matching template variable")
		case workloadrule.ResourceBackupClass:
			return policyError("backup-state-class", location+".backup.enabled", "cache or ephemeral storage cannot be backed up")
		case workloadrule.ResourceBackupConsistency:
			return policyError("backup-consistency", location+".dataset", "snapshot consistency requires a dataset")
		}
	}
	for _, id := range slices.Sorted(maps.Keys(credentials)) {
		path := credentials[id].(object)["path"].(string)
		location := "$.credentials." + id + ".path"
		if err := checkHostPath(credentialRoot, path, location); err != nil {
			var detail *DocumentError
			if errors.As(err, &detail) && detail.Code == "path-containment" {
				return documentError("credential-path", location, detail.Err)
			}
			return err
		}
	}
	return nil
}

func checkImage(runtime object, location string) error {
	if !inputrule.Image(runtime["image"].(string)) {
		return policyError("runtime-image", location+".image", "image must be an OCI reference such as registry.example/app:1")
	}
	return nil
}

func validateRuntime(id string, runtime object) error {
	location := "$.services." + id + ".runtime"
	// Cockpit starts a job by its ID, and the appliance's own jobs use these.
	if id == "protected-restart" || strings.HasPrefix(id, "nas-") {
		return policyError("service-id", "$.services."+id, "the prefix nas- and the name protected-restart belong to the appliance")
	}
	root := filepath.Join(AppRoot, id)
	switch runtime["type"] {
	case "compose":
		images, _ := runtime["images"].(object)
		for _, container := range slices.Sorted(maps.Keys(images)) {
			if err := checkImage(object{"image": images[container]}, location+".images."+container); err != nil {
				return err
			}
		}
		return checkHostPath(root, runtime["source"].(string), location+".source")
	case "vm", "quadlet":
		return checkHostPath(root, runtime["source"].(string), location+".source")
	case "python":
		if script, ok := runtime["entrypoint"].(object)["script"].(string); ok && (!fs.ValidPath(script) || script == ".") {
			return policyError("runtime-command", location+".entrypoint.script", "script must be a path within the application source")
		}
		if err := checkHostPath(root, runtime["source"].(string), location+".source"); err != nil {
			return err
		}
		return checkImage(runtime, location)
	case "oci":
		return checkImage(runtime, location)
	case "systemd":
		if !workloadrule.Unit(runtime["unit"].(string)) {
			return policyError("runtime-unit", location+".unit", "systemd runtime unit is invalid, reserved for the appliance, or in the generated nas-v2- namespace")
		}
	}
	return nil
}

func validateWorkload(location string, workload object, kind string) error {
	workloadKind, _ := workload["kind"].(string)
	schedules := -1
	if workload["schedules"] != nil {
		schedules = len(items(workload, "schedules"))
	}
	onDemand := workload["activation"] == "on-demand"
	switch workloadrule.Workload(workloadKind, onDemand, workload["activation"] != nil, workload["idleSeconds"] != nil, schedules, kind) {
	case workloadrule.WorkloadOK: // the lifecycle is accepted
	case workloadrule.WorkloadIdle:
		return policyError("workload-lifecycle", location+".idleSeconds", "on-demand daemons require idleSeconds")
	case workloadrule.WorkloadSchedules:
		return policyError("workload-lifecycle", location+".schedules", "daemons cannot declare schedules")
	case workloadrule.WorkloadJob:
		return policyError("workload-lifecycle", location, "jobs cannot declare daemon activation or idle fields")
	case workloadrule.WorkloadSession:
		return policyError("workload-lifecycle", location, "sessions cannot declare daemon or job lifecycle fields")
	case workloadrule.WorkloadRuntime:
		return policyError("runtime-session", strings.TrimSuffix(location, ".workload")+".runtime.type", "sessions require direct OCI runtime")
	case workloadrule.WorkloadKind:
		return policyError("workload-kind", location+".kind", "workload kind must be daemon, job or session")
	}
	return nil
}

func servicePolicy(service, profiles object) object {
	if id, ok := service["networkProfile"].(string); ok {
		policy, _ := profiles[id].(object)
		return policy
	}
	policy, _ := service["network"].(object)
	return policy
}

func validateServicePolicy(location string, service, profiles object) error {
	profile, hasProfile := service["networkProfile"].(string)
	policy := servicePolicy(service, profiles)
	hostPorts, _ := policy["allowedHostPorts"].([]any)
	for i, value := range hostPorts {
		port := portNumber(value)
		if firewallrule.ClaimsSensitive(port, port, "tcp") || firewallrule.ClaimsSensitive(port, port, "udp") {
			return policyError("network-policy", fmt.Sprintf("%s.network.allowedHostPorts[%d]", location, i), "an isolated workload cannot reach ssh or mDNS on the host or connect to Caddy private doors")
		}
	}
	mode, _ := policy["mode"].(string)
	runtime, _ := service["runtime"].(object)["type"].(string)
	kind, _ := service["workload"].(object)["kind"].(string)
	if err := validateSandbox(location+".sandbox", service["sandbox"].(object), runtime, mode); err != nil {
		return err
	}
	if program := service["runtime"].(object); runtime == "python" && ownsUsers(service) &&
		max(portNumber(program["uid"]), portNumber(program["gid"])) >= workloadrule.HostIDCount {
		return policyError("runtime-identity", location+".runtime", fmt.Sprintf("an application with users of its own has the users and groups up to %d; a higher one needs sandbox.userNamespace: host", workloadrule.HostIDCount-1))
	}
	routes, _ := service["routes"].(object)
	listeners, _ := service["listeners"].(object)
	switch workloadrule.Network(
		hasProfile, service["network"] != nil, claimrule.Contains(slices.Collect(maps.Keys(profiles)), profile),
		policy["vlanId"] != nil, mode, workloadrule.ManagedBridge(service["managed"] == true, runtime),
		kind == "session", len(routes) != 0 || len(listeners) != 0,
	) {
	case workloadrule.NetworkOK: // the network policy is accepted
	case workloadrule.NetworkBoth:
		return policyError("network-policy", location, "use either network or networkProfile")
	case workloadrule.NetworkUnknownProfile:
		return policyError("missing-reference", location+".networkProfile", "unknown network profile")
	case workloadrule.NetworkVLAN:
		return policyError("network-vlan", location+".network.vlanId", "VLAN selection requires isolated networking")
	case workloadrule.NetworkVLANRuntime:
		return policyError("network-vlan-runtime", location+".network.vlanId", "VLAN selection requires a managed OCI, Quadlet, or Compose runtime")
	case workloadrule.NetworkSessionEndpoints:
		return policyError("network-session-endpoints", location, "sessions cannot expose fixed routes or listeners")
	case workloadrule.NetworkIsolatedRuntime:
		return policyError("network-isolated-runtime", location+".network.mode", "isolated networking requires a managed bridged runtime")
	}
	return nil
}

func dumpAttachmentNames(service, resources, artifact object, artifactID string) []string {
	if service["workload"].(object)["kind"] != "job" || artifact["stateClass"] != "derived" ||
		artifact["scope"] != "system" || artifact["backup"].(object)["enabled"] == true {
		return nil
	}
	var names []string
	for _, value := range items(service, "storage") {
		attachment := value.(object)
		if attachment["access"] != "read" {
			continue
		}
		id := attachment["resource"].(string)
		source, _ := resources[id].(object)
		if source["stateClass"] == "authoritative" {
			backup := source["backup"].(object)
			if backup["enabled"] == true && backup["consistency"] == "native-dump" {
				names = append(names, id)
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	return append(names, artifactID)
}

func validateAttachments(location string, service, resources, credentials object, paths StoragePaths) error {
	runtime, _ := service["runtime"].(object)["type"].(string)
	resourceIDs, credentialIDs := slices.Collect(maps.Keys(resources)), slices.Collect(maps.Keys(credentials))
	var mounts []string
	for i, value := range items(service, "storage") {
		attachment := value.(object)
		path := fmt.Sprintf("%s.storage[%d]", location, i)
		if !claimrule.Contains(resourceIDs, attachment["resource"].(string)) {
			return policyError("missing-reference", path+".resource", "unknown storage resource")
		}
		// An appliance unit already has its paths; its attachments only declare
		// them for backups.
		if runtime != "systemd" {
			id := attachment["resource"].(string)
			resource := resources[id].(object)
			host := resource["path"].(string)
			var dumpNames []string
			if filepath.Dir(host) == paths.stagingRoot() && attachment["access"] == "write" {
				dumpNames = dumpAttachmentNames(service, resources, resource, id)
			}
			if err := paths.checkWorkloadPath(host, dumpNames); err != nil {
				return documentError("storage-protected", path+".resource", err)
			}
		}
		if python := service["runtime"].(object); runtime == "python" &&
			!workloadrule.PythonIdentity(portNumber(python["uid"]), portNumber(python["gid"]), attachment["access"] == "write") {
			return policyError("runtime-identity", path+".access", "writable storage requires the uid that owns it in runtime.uid")
		}
		mount, err := absolutePath(attachment["mountPath"].(string), path+".mountPath")
		if err != nil {
			return err
		}
		// Each container of a Compose application has its own file system.
		if target, _ := attachment["target"].(string); target != "" {
			mount = target + ":" + mount
		}
		switch workloadrule.Attach(runtime, mounts, mount, attachment["target"] != nil, attachment["mountTag"] != nil) {
		case workloadrule.AttachOK: // the mount is accepted
		case workloadrule.AttachConflict:
			return policyError("storage-conflict", path+".mountPath", "conflicting storage mount target")
		case workloadrule.AttachTarget:
			return policyError("compose-target", path+".target", "Compose storage requires a target service")
		case workloadrule.AttachVMTag:
			return policyError("vm-storage", path+".mountTag", "VM storage requires a virtiofs mountTag")
		}
		mounts = append(mounts, mount)
	}
	for i, value := range items(service, "credentials") {
		attachment := value.(object)
		path := fmt.Sprintf("%s.credentials[%d]", location, i)
		if !claimrule.Contains(credentialIDs, attachment["credential"].(string)) {
			return policyError("missing-reference", path+".credential", "unknown credential")
		}
		use, _ := attachment["use"].(string)
		mount, hasMount := attachment["mountPath"].(string)
		if !workloadrule.CredentialFile(use, hasMount) {
			return policyError("credential-attachment", path+".mountPath", "file credentials require a mountPath")
		}
		if use == "file" {
			if _, err := absolutePath(mount, path+".mountPath"); err != nil {
				return err
			}
		}
		if !workloadrule.ComposeTarget(runtime, attachment["target"] != nil) {
			return policyError("compose-target", path+".target", "Compose credentials require a target service")
		}
	}
	for i, value := range items(service["resources"].(object), "accelerators") {
		accelerator := value.(object)
		path := fmt.Sprintf("%s.resources.accelerators[%d]", location, i)
		mode, _ := accelerator["mode"].(string)
		device, _ := accelerator["device"].(string)
		switch workloadrule.Accelerator(runtime, mode, device, accelerator["target"] != nil) {
		case workloadrule.AcceleratorOK: // the accelerator is accepted
		case workloadrule.AcceleratorPassthrough:
			return policyError("gpu-passthrough", path, "VM GPUs require passthrough and an explicit PCI selector")
		case workloadrule.AcceleratorTarget:
			return policyError("compose-target", path+".target", "Compose accelerators require a target service")
		case workloadrule.AcceleratorMode:
			return policyError("gpu-mode", path+".mode", "non-VM GPUs require shared mode")
		}
	}
	if len(items(service, "files")) != 0 {
		return policyError("managed-file-unavailable", location+".files", "managed file delivery is unavailable")
	}
	return nil
}

// requireCapabilities checks an enabled service. A disabled one may name
// hardware that is no longer present.
func requireCapabilities(location string, service object, platform map[string]bool) error {
	if platform == nil || service["enabled"] == false {
		return nil
	}
	for _, value := range items(service, "requiresCapabilities") {
		if capability := value.(string); !platform[capability] {
			return documentError("platform-capability", location+".requiresCapabilities", fmt.Errorf("unavailable platform capability %q", capability))
		}
	}
	return nil
}

// requireNetworks checks the networks of an enabled service against those of
// the appliance.
func requireNetworks(location string, service object, platform Platform) error {
	if platform.Capabilities == nil || service["enabled"] == false {
		return nil
	}
	for _, kind := range []string{"routes", "listeners"} {
		for _, id := range slices.Sorted(maps.Keys(service[kind].(object))) {
			for _, name := range stringItems(service[kind].(object)[id].(object), "networks") {
				if _, known := platform.Networks[name]; !known && name != appmodel.LAN {
					return documentError("network-unknown", location+"."+kind+"."+id+".networks", fmt.Errorf("the appliance has no network %q", name))
				}
			}
		}
	}
	return nil
}

// requirePorts keeps an enabled application off the ports that the configuration
// of the appliance gives to its own services.
func requirePorts(location string, service, profiles object, platform Platform) error {
	if service["enabled"] == false {
		return nil
	}
	mode := servicePolicy(service, profiles)["mode"]
	claim := func(location string, wanted ...workloadrule.PortClaim) error {
		for _, port := range platform.Ports {
			if workloadrule.Overlap(wanted, workloadrule.PortClaim{Protocol: port.Protocol, First: port.Port, Last: port.Port}) >= 0 {
				return policyError("port-reserved", location, fmt.Sprintf("%s of the NAS uses port %d/%s", port.Service, port.Port, port.Protocol))
			}
		}
		return nil
	}
	// A route to the port of a service of the NAS would show that service under
	// the access rules of the application. Only an adopted unit can be one.
	if mode != "isolated" && service["runtime"].(object)["type"] != "systemd" {
		for _, id := range slices.Sorted(maps.Keys(service["routes"].(object))) {
			target := service["routes"].(object)[id].(object)["target"].(object)
			host, _ := target["host"].(string)
			if port := portNumber(target["port"]); port != 0 && onHost(host, platform.PublicHost) {
				if err := claim(location+".routes."+id, workloadrule.PortClaim{Protocol: "tcp", First: port, Last: port}); err != nil {
					return err
				}
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(service["listeners"].(object))) {
		listener := service["listeners"].(object)[id].(object)
		exposure := listener["exposure"].(object)
		protocol, _ := listener["protocol"].(string)
		wanted := []workloadrule.PortClaim{{Protocol: protocol, First: portNumber(exposure["start"]), Last: portNumber(exposure["end"])}}
		if exposure["port"] != nil {
			wanted[0].First, wanted[0].Last = portNumber(exposure["port"]), portNumber(exposure["port"])
		}
		// On the network of the NAS, targetPort is another port of the NAS.
		if target := portNumber(listener["targetPort"]); target != 0 && mode != "isolated" {
			wanted = append(wanted, workloadrule.PortClaim{Protocol: protocol, First: target, Last: target})
		}
		if err := claim(location+".listeners."+id, wanted...); err != nil {
			return err
		}
	}
	return nil
}

func validateSemantics(document object, platform map[string]bool, paths StoragePaths) error {
	if err := paths.Validate(); err != nil {
		return err
	}
	resources, credentials := document["storageResources"].(object), document["credentials"].(object)
	if err := validateResources(resources, credentials); err != nil {
		return err
	}
	profiles, services := document["networkProfiles"].(object), document["services"].(object)
	for _, id := range slices.Sorted(maps.Keys(profiles)) {
		profile := profiles[id].(object)
		mode, _ := profile["mode"].(string)
		if !workloadrule.ProfileVLAN(profile["vlanId"] != nil, mode) {
			return policyError("network-vlan", "$.networkProfiles."+id+".vlanId", "VLAN selection requires isolated networking")
		}
	}
	serviceIDs := slices.Sorted(maps.Keys(services))
	for _, id := range serviceIDs {
		service := services[id].(object)
		location := "$.services." + id
		runtime := service["runtime"].(object)
		if err := validateRuntime(id, runtime); err != nil {
			return err
		}
		if err := validateWorkload(location+".workload", service["workload"].(object), runtime["type"].(string)); err != nil {
			return err
		}
		if err := requireCapabilities(location, service, platform); err != nil {
			return err
		}
		if err := validateServicePolicy(location, service, profiles); err != nil {
			return err
		}
		if err := validateAttachments(location, service, resources, credentials, paths); err != nil {
			return err
		}
		if err := validateIdentity(location, service, profiles); err != nil {
			return err
		}
	}
	if err := validateHostIDs(services, serviceIDs); err != nil {
		return err
	}
	if err := validateRoutesAndListeners(services, profiles, serviceIDs); err != nil {
		return err
	}
	if err := validateConnections(services, profiles, serviceIDs); err != nil {
		return err
	}
	if err := validateGrants(services, profiles, serviceIDs); err != nil {
		return err
	}
	return validateDependencies(services, serviceIDs)
}
