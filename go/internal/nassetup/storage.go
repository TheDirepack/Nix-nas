package nassetup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const (
	defaultProbe = 30 * time.Second

	storageUnconfirmed    = "Refusing to create the pool: repeat --confirm-storage-device once for every configured storage.devices path"
	storageNotDestructive = "Creating a new ZFS pool requires --allow-destructive-storage"
)

func (s *Setup) listExists(program, name string, timeout time.Duration) (bool, error) {
	result, err := s.run([]string{program, "list", "-H", name}, RunOpts{NoCheck: true, Timeout: timeout})
	if err != nil {
		return false, err
	}
	if result.ReturnCode == 0 {
		return true, nil
	}
	reason := strings.TrimSpace(result.Stderr)
	if result.ReturnCode == 1 && reason == "" || strings.Contains(reason, "no such pool") || strings.Contains(reason, "does not exist") {
		return false, nil
	}
	return false, setupErrorf("Unable to tell whether %s exists: %s", name, reason)
}

func (s *Setup) poolExists(timeout time.Duration) (bool, error) {
	return s.listExists("zpool", s.Cfg.ZFSPool.String(), timeout)
}

// poolImportable reports whether the disks hold the configured pool although it
// is not imported, as after a new installation of the system disk.
func (s *Setup) poolImportable() (bool, error) {
	// zpool import without a name only lists, and exits 1 when nothing is
	// available.
	listed, err := s.runStorageHost([]string{"zpool", "import"}, RunOpts{NoCheck: true, Timeout: s.Cfg.CommandTimeout}, "")
	if err != nil {
		return false, err
	}
	if listed.ReturnCode > 1 {
		return false, setupErrorf("Unable to list importable ZFS pools: %s", strings.TrimSpace(listed.Stderr))
	}
	return slices.ContainsFunc(strings.Split(listed.Stdout, "\n"), func(line string) bool {
		fields := strings.Fields(line)
		return len(fields) >= 2 && fields[0] == "pool:" && fields[1] == s.Cfg.ZFSPool.String()
	}), nil
}

// poolPresentOrAbsent is poolExists for a caller that may offer the disks for a
// new pool: a pool that is only not imported is an error, not an absence.
func (s *Setup) poolPresentOrAbsent() (bool, error) {
	present, err := s.poolExists(defaultProbe)
	if err != nil || present {
		return present, err
	}
	importable, err := s.poolImportable()
	if err != nil {
		return false, err
	}
	if importable {
		pool := s.Cfg.ZFSPool.String()
		return false, setupErrorf("The disks already hold a ZFS pool named %s, which is not imported. To keep its data, import it with `zpool import -N %s` and open this page again. Setup does not erase it; destroy it yourself if it holds nothing you need", pool, pool)
	}
	return false, nil
}

func (s *Setup) datasetExists(timeout time.Duration) (bool, error) {
	return s.listExists("zfs", s.Cfg.ZFSDataset.String(), timeout)
}

// runStorageHost runs argv in a transient root unit in the host device
// namespace. The unit outlives a killed `systemd-run --wait` client, so a
// bounded caller also bounds the unit itself.
func (s *Setup) runStorageHost(argv []string, opts RunOpts, unit string) (Completed, error) {
	if unit == "" {
		random := make([]byte, 8)
		if _, err := rand.Read(random); err != nil {
			return Completed{}, err
		}
		unit = "nas-storage-host-" + hex.EncodeToString(random) + ".service"
	}
	command := []string{
		"systemd-run", "--quiet", "--wait", "--collect", "--pipe", "--unit", unit,
		"--property=Type=exec",
		"--property=User=root",
		"--property=Group=root",
		"--property=UMask=0077",
		"--property=NoNewPrivileges=yes",
		"--property=PrivateDevices=no",
		"--property=DevicePolicy=auto",
		"--setenv=NAS_SETUP_ALLOW_ROOT=1",
	}
	if opts.Timeout > 0 {
		command = append(command, fmt.Sprintf("--property=RuntimeMaxSec=%d", max(1, int(opts.Timeout.Seconds()))))
	}
	command = append(command, "--")
	command = append(command, argv...)
	return s.runRoot(command, opts)
}

func newCreationRequest(storage setupconfig.Storage) *creationRequest {
	if !storage.CreatePool {
		return nil
	}
	return &creationRequest{Topology: storage.Topology, Devices: append([]string{}, storage.Devices...), Ashift: storage.Ashift, WipeDevices: storage.WipeDevices}
}

// storageCheck is what the storage recheck found: whether the pool exists and
// the disk identities read now. observed is built only here, from the devices
// the recheck inspected.
type storageCheck struct {
	poolPresent bool
	observed    storageplanrule.Observed
}

// validateStorageRequest rechecks the devices a new pool would be created on
// and captures their identities; an existing pool captures none.
func (s *Setup) validateStorageRequest(storage setupconfig.Storage, confirmed []string, allowDestructive bool) (storageCheck, error) {
	exists, err := s.poolPresentOrAbsent()
	if err != nil {
		return storageCheck{}, err
	}
	if exists {
		return storageCheck{poolPresent: true}, nil
	}
	if !storage.CreatePool {
		return storageCheck{}, setupErrorf("ZFS pool %s does not exist. Configure storage.createPool/devices or create/import it before setup.", s.Cfg.ZFSPool.String())
	}
	devices := append([]string(nil), storage.Devices...)
	sortedConfirmed := append([]string(nil), confirmed...)
	sortedDevices := append([]string(nil), devices...)
	sort.Strings(sortedConfirmed)
	sort.Strings(sortedDevices)
	if len(confirmed) != len(devices) || strings.Join(sortedConfirmed, "\x00") != strings.Join(sortedDevices, "\x00") {
		return storageCheck{}, setupErrorf(storageUnconfirmed)
	}
	if !allowDestructive {
		return storageCheck{}, setupErrorf(storageNotDestructive)
	}
	var missing, notBlock, aliases []string
	underlying := map[uint64]string{}
	order := []uint64{}
	for _, device := range devices {
		info, err := s.Stat(device)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, device)
			continue
		}
		if err != nil {
			return storageCheck{}, setupErrorf("Unable to inspect configured storage device %s: %v", device, err)
		}
		if !info.IsBlock {
			notBlock = append(notBlock, device)
			continue
		}
		if previous, seen := underlying[info.Rdev]; seen {
			aliases = append(aliases, previous+" and "+device)
		} else {
			underlying[info.Rdev] = device
			order = append(order, info.Rdev)
		}
	}
	switch {
	case len(missing) > 0:
		return storageCheck{}, setupErrorf("Configured storage device(s) do not exist: %s", strings.Join(missing, ", "))
	case len(notBlock) > 0:
		return storageCheck{}, setupErrorf("Configured storage path(s) are not block devices: %s", strings.Join(notBlock, ", "))
	case len(aliases) > 0:
		return storageCheck{}, setupErrorf("Multiple configured paths refer to the same block device: %s", strings.Join(aliases, ", "))
	}
	if err := s.validateUnusedDevices(underlying, order); err != nil {
		return storageCheck{}, err
	}
	snapshot := make([]setuprule.DeviceIdentity, 0, len(order))
	for _, number := range order {
		identity, err := s.storageDeviceIdentity(underlying[number], number)
		if err != nil {
			return storageCheck{}, setupErrorf("Unable to capture storage device identity: %v", err)
		}
		snapshot = append(snapshot, identity)
	}
	return storageCheck{observed: storageplanrule.Observe(snapshot)}, nil
}

func majorMinor(number uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(number), unix.Minor(number))
}

func readTrimmed(path string) (string, error) {
	// #nosec G304 -- reads kernel device metadata selected by the storage inventory.
	raw, err := os.ReadFile(path)
	return strings.TrimSpace(string(raw)), err
}

func (s *Setup) storageDeviceIdentity(device string, number uint64) (setuprule.DeviceIdentity, error) {
	identity := majorMinor(number)
	sysPath, err := filepath.EvalSymlinks(filepath.Join(s.Cfg.SysBlockRoot, identity))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	start, disk := "", sysPath
	if _, err := os.Stat(filepath.Join(sysPath, "partition")); err == nil {
		if start, err = readTrimmed(filepath.Join(sysPath, "start")); err != nil {
			return setuprule.DeviceIdentity{}, err
		}
		disk = filepath.Dir(sysPath)
	}
	diskSeq, err := readTrimmed(filepath.Join(disk, "diskseq"))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	size, err := readTrimmed(filepath.Join(sysPath, "size"))
	if err != nil {
		return setuprule.DeviceIdentity{}, err
	}
	return setuprule.DeviceIdentity{
		Path: device, MajorMinor: identity, SysPath: sysPath,
		DiskSeq: diskSeq, Start: start, Size: size,
	}, nil
}

type lsblkNode struct {
	Path        string      `json:"path"`
	IDLink      *string     `json:"id-link"`
	MajMin      string      `json:"maj:min"`
	Type        string      `json:"type"`
	Mountpoints []*string   `json:"mountpoints"`
	Size        *uint64     `json:"size"`
	Model       *string     `json:"model"`
	Serial      *string     `json:"serial"`
	RO          bool        `json:"ro"`
	Children    []lsblkNode `json:"children"`
}

type blockDevice struct {
	Path string `json:"path"`
	// StablePath names the disk by model and serial and survives a reboot; it
	// is Path for a disk without such a name.
	StablePath string  `json:"stablePath"`
	Identity   string  `json:"identity"`
	Type       string  `json:"type"`
	Size       *uint64 `json:"size"`
	Model      string  `json:"model"`
	Serial     string  `json:"serial"`
	Available  bool    `json:"available"`
}

// storageDeviceInventory lists block devices and marks those that are in use:
// mounted, swap, read-only, a live mapper/RAID holder, or the ancestor of
// any of those.
func (s *Setup) storageDeviceInventory() ([]blockDevice, error) {
	rows, err := s.inventory()
	if err != nil {
		return nil, setupErrorf("Unable to validate storage device inventory: %v", err)
	}
	return rows, nil
}

func isMajorMinor(value string) bool {
	colon := strings.IndexByte(value, ':')
	if colon <= 0 || colon == len(value)-1 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if i != colon && (value[i] < '0' || value[i] > '9') {
			return false
		}
	}
	return true
}

func (s *Setup) inventory() ([]blockDevice, error) {
	lsblk, err := s.runStorageHost([]string{"lsblk", "--json", "--bytes", "--paths", "--tree", "--output", "PATH,ID-LINK,MAJ:MIN,TYPE,MOUNTPOINTS,SIZE,MODEL,SERIAL,RO"}, RunOpts{}, "")
	if err != nil {
		return nil, err
	}
	var document struct {
		BlockDevices []lsblkNode `json:"blockdevices"`
	}
	if err := decodeLenient([]byte(lsblk.Stdout), &document); err != nil {
		return nil, err
	}
	if len(document.BlockDevices) == 0 {
		return nil, errors.New("missing blockdevices")
	}
	swapOutput, err := s.runStorageHost([]string{"cat", "/proc/swaps"}, RunOpts{}, "")
	if err != nil {
		return nil, err
	}
	swapLines := strings.Split(swapOutput.Stdout, "\n")
	if !strings.HasPrefix(swapLines[0], "Filename") {
		return nil, errors.New("missing swap header")
	}
	swaps := map[string]bool{}
	swapDevices := map[string]bool{}
	for _, line := range swapLines[1:] {
		if fields := strings.Fields(line); len(fields) > 0 {
			swaps[fields[0]] = true
		}
	}
	for path := range swaps {
		info, err := s.Stat(path)
		// A deleted swap file, or a name that the kernel escaped, is not a device.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.IsBlock {
			swapDevices[majorMinor(info.Rdev)] = true
		}
	}
	unsafe := map[string]bool{}
	var rows []blockDevice
	var visit func(node lsblkNode, parents []string, ancestorInUse bool) error
	visit = func(node lsblkNode, parents []string, ancestorInUse bool) error {
		if !isMajorMinor(node.MajMin) {
			return errors.New("invalid device identity")
		}
		if node.Path == "" || node.Type == "" || node.Mountpoints == nil {
			return errors.New("invalid device mount information")
		}
		chain := append(append([]string(nil), parents...), node.MajMin)
		row := blockDevice{Path: node.Path, StablePath: node.Path, Identity: node.MajMin, Type: node.Type, Size: node.Size}
		if node.IDLink != nil && *node.IDLink != "" {
			row.StablePath = "/dev/disk/by-id/" + *node.IDLink
		}
		if node.Model != nil {
			row.Model = *node.Model
		}
		if node.Serial != nil {
			row.Serial = *node.Serial
		}
		rows = append(rows, row)
		mounted := false
		for _, mount := range node.Mountpoints {
			mounted = mounted || (mount != nil && *mount != "")
		}
		inUse := ancestorInUse || mounted || swaps[node.Path] || swapDevices[node.MajMin] || node.RO ||
			(node.Type != "disk" && node.Type != "part" && node.Type != "loop")
		if inUse {
			for _, item := range chain {
				unsafe[item] = true
			}
		}
		for _, child := range node.Children {
			if err := visit(child, chain, inUse); err != nil {
				return err
			}
		}
		return nil
	}
	for _, root := range document.BlockDevices {
		if err := visit(root, nil, false); err != nil {
			return nil, err
		}
	}
	for i := range rows {
		rows[i].Available = !unsafe[rows[i].Identity]
	}
	return rows, nil
}

func (s *Setup) validateUnusedDevices(devices map[uint64]string, order []uint64) error {
	rows, err := s.storageDeviceInventory()
	if err != nil {
		return err
	}
	inventory := map[string]blockDevice{}
	for _, row := range rows {
		inventory[row.Identity] = row
	}
	for _, number := range order {
		identity := majorMinor(number)
		row, ok := inventory[identity]
		if !ok {
			return setupErrorf("Storage device missing from inventory: %s", devices[number])
		}
		if !row.Available {
			return setupErrorf("Configured storage device is in use or read-only: %s", devices[number])
		}
	}
	return nil
}

// managedDatasetEncrypted reports whether the managed dataset exists with
// encryption; an unknown state counts as encrypted.
func (s *Setup) managedDatasetEncrypted() bool {
	exists, err := s.datasetExists(defaultProbe)
	if err != nil {
		return true
	}
	if !exists {
		return false
	}
	completed, err := s.runStorageHost([]string{"zfs", "get", "-H", "-o", "value", "encryption", s.Cfg.ZFSDataset.String()}, RunOpts{NoCheck: true}, "")
	if err != nil {
		return true
	}
	return completed.ReturnCode != 0 || strings.TrimSpace(completed.Stdout) != "off"
}

// setupStorage hands the approved disks to the host storage unit. The helper
// refuses when the pool's presence no longer matches them. The KeePass password
// follows the plan on stdin only when the dataset is encrypted.
func (s *Setup) setupStorage(storage setupconfig.Storage, keepass secret.KeePassPassword, encrypt bool, approved setuprule.ApprovedDevices) (storageResult, error) {
	request := newCreationRequest(storage)
	plan := storageplanrule.PlanLines(encrypt, storage.Topology, storage.Ashift, storage.WipeDevices, approved)
	holders := []secret.Holder{secret.FromBytes([]byte(strings.Join(plan, "\n")))}
	if encrypt {
		holders = append(holders, keepass)
	}
	payload := secret.Lines(holders...)
	completed, err := s.runStorageHost([]string{s.Cfg.StorageBin}, RunOpts{Input: &payload, OwnErrors: true, Timeout: s.Cfg.CommandTimeout}, StorageMutationUnit)
	if err != nil {
		return storageResult{}, err
	}
	var reply storageHelperResult
	if err := decodeStrict([]byte(completed.Stdout), &reply); err != nil {
		return storageResult{}, setupErrorf("The setup storage helper returned an invalid result")
	}
	if reply.CreatedPool == nil || reply.CreatedDataset == nil {
		return storageResult{}, setupErrorf("The setup storage helper did not return its mutation result")
	}
	return storageResult{
		Pool: s.Cfg.ZFSPool, Dataset: s.Cfg.ZFSDataset, Root: s.Cfg.ZFSRoot, CreationRequest: request,
		CreatedPool: *reply.CreatedPool, CreatedDataset: *reply.CreatedDataset, Encrypted: encrypt,
	}, nil
}

type runtimePrepared struct {
	Mounted                    bool `json:"mounted"`
	RuntimeDirectoriesPrepared bool `json:"runtimeDirectoriesPrepared"`
}

func (s *Setup) prepareStorageRuntime(keepass secret.KeePassPassword, encrypt bool) (runtimePrepared, error) {
	if encrypt {
		activate, err := s.coordinatedChild([]string{"nas-secrets", "activate-setup-stdin"})
		if err != nil {
			return runtimePrepared{}, err
		}
		payload := secret.Lines(keepass)
		if _, err := s.runInteractivePrivileged(activate, RunOpts{Input: &payload, OwnErrors: true}); err != nil {
			return runtimePrepared{}, err
		}
		if _, err := s.runRoot([]string{"systemctl", "start", "nas-zfs-unlock.service"}, RunOpts{}); err != nil {
			return runtimePrepared{}, err
		}
	}
	if _, err := s.runStorageHost([]string{"nas-zfs-mount-check"}, RunOpts{}, ""); err != nil {
		return runtimePrepared{}, err
	}
	if _, err := s.runStorageHost([]string{"systemd-tmpfiles", "--create", "--graceful"}, RunOpts{}, ""); err != nil {
		return runtimePrepared{}, err
	}
	// Boot-time seeding skips an unmounted ZFS root. Run it now against the
	// newly mounted data root before reconciling any managed services.
	if _, err := s.runRoot([]string{"systemctl", "restart", "nas-managed-services-seed.service"}, RunOpts{}); err != nil {
		return runtimePrepared{}, err
	}
	return runtimePrepared{Mounted: true, RuntimeDirectoriesPrepared: true}, nil
}

// storageReady proves the pool, the dataset and the worker mount check. Any
// probe failure or timeout counts as not ready.
func (s *Setup) storageReady() bool {
	pool, err := s.poolExists(defaultProbe)
	if err != nil || !pool {
		return false
	}
	dataset, err := s.datasetExists(defaultProbe)
	if err != nil || !dataset {
		return false
	}
	check, err := s.runStorageHost([]string{"nas-zfs-mount-check"}, RunOpts{NoCheck: true}, "")
	return err == nil && check.ReturnCode == 0
}

func (s *Setup) storageRuntimeReady() bool {
	if !s.storageReady() {
		return false
	}
	info, err := os.Stat(filepath.Join(s.Cfg.ZFSRoot, "nas-control"))
	if err != nil || !info.IsDir() {
		return false
	}
	desired, err := os.Stat(s.Cfg.ManagedServicesDesired)
	return err == nil && (desired.IsDir() || desired.Mode().IsRegular())
}
