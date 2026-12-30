package nassetup

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const (
	defaultProbe = 30 * time.Second

	storageUnconfirmed    = "Refusing to create the pool: repeat --confirm-storage-device once for every configured storage.devices path"
	storageNotDestructive = "Creating a new ZFS pool requires --allow-destructive-storage"
)

// storage asks the backend. Questions about disks, and those that change a
// pool, need the devices of the host.
func (s *Setup) storage(host bool, timeout time.Duration) storage.Backend {
	return storage.Open(s.Cfg.StorageBackend, func(argv ...string) (storage.Result, error) {
		opts := RunOpts{NoCheck: true, Timeout: timeout}
		var completed Completed
		var err error
		if host {
			completed, err = s.runStorageHost(argv, opts, "")
		} else {
			completed, err = s.run(argv, opts)
		}
		return storage.Result{Code: completed.ReturnCode, Stdout: completed.Stdout, Stderr: completed.Stderr}, err
	})
}

func (s *Setup) poolExists(timeout time.Duration) (bool, error) {
	return s.storage(false, timeout).PoolPresent(s.Cfg.StoragePool.String())
}

// poolImportable reports whether disks hold the pool although it is not imported.
func (s *Setup) poolImportable() (bool, error) {
	pools, err := s.storage(true, s.Cfg.CommandTimeout).Importable()
	return slices.ContainsFunc(pools, func(found storage.Importable) bool { return found.Name == s.Cfg.StoragePool.String() }), err
}

// poolPresentOrAbsent is poolExists for a caller that may use the disks for a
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
		return false, setupErrorf("The disks already hold a ZFS pool named %s, which is not imported. To keep its data, import it on the storage page of the setup wizard or with `nas-setup import-pool`. Setup does not erase it; destroy it yourself if it holds nothing you need", s.Cfg.StoragePool)
	}
	return false, nil
}

// storageOptions is what the storage page of the wizard offers.
type storageOptions struct {
	Backend  storageplanrule.Backend   `json:"backend"`
	Backends []storageplanrule.Backend `json:"backends"`
	Devices  []storage.Device          `json:"devices"`
	// Presets are the pools to propose, the recommended one first.
	Presets []storagePreset `json:"presets"`
	Pool    PoolName        `json:"pool"`
	Dataset DatasetName     `json:"dataset"`
	// Algorithms are the ciphers to choose from, the current one is Algorithm.
	Algorithm           string                               `json:"algorithm"`
	Algorithms          []string                             `json:"algorithms"`
	AlgorithmsByBackend map[storageplanrule.Backend][]string `json:"algorithmsByBackend"`
	PoolPresent         bool                                 `json:"poolPresent"`
	// Importable are the pools on the disks that are not imported.
	Importable []storage.Importable `json:"importable"`
}

func (s *Setup) storageOptions() (storageOptions, error) {
	options := storageOptions{
		Backend:    s.Cfg.StorageBackend,
		Backends:   []storageplanrule.Backend{storageplanrule.ZFS, storageplanrule.Btrfs},
		Pool:       s.Cfg.StoragePool,
		Dataset:    s.Cfg.StorageVolume,
		Algorithm:  s.Cfg.Algorithm,
		Algorithms: algorithmsFor(s.Cfg.StorageBackend),
		AlgorithmsByBackend: map[storageplanrule.Backend][]string{
			storageplanrule.ZFS:   algorithms,
			storageplanrule.Btrfs: btrfsAlgorithms,
		},
	}
	var err error
	if options.Devices, err = s.storageDeviceInventory(); err != nil {
		return storageOptions{}, err
	}
	options.Presets = allStoragePresets(s.Cfg.StorageBackend, options.Devices)
	if options.PoolPresent, err = s.poolExists(defaultProbe); err != nil {
		return storageOptions{}, err
	}
	options.Importable, err = s.storage(true, s.Cfg.CommandTimeout).Importable()
	return options, err
}

// inspectPool reads a pool that another system made without writing to it.
func (s *Setup) inspectPool(choice storageChoice) (found storage.Inspection, err error) {
	err = s.Acquire("inspect-pool", OperationClasses, false, func() error {
		if err := s.requireUnstarted(); err != nil {
			return err
		}
		if err := s.chooseStorage(choice); err != nil {
			return err
		}
		pool := s.Cfg.StoragePool.String()
		present, err := s.poolExists(defaultProbe)
		if err != nil {
			return err
		}
		if present {
			return setupErrorf("ZFS pool %s is already imported", pool)
		}
		found, err = s.storage(true, s.Cfg.CommandTimeout).InspectPool(pool)
		return err
	})
	return found, err
}

// importPool imports a pool that another system made, so that a plan can use it.
func (s *Setup) importPool(choice storageChoice, usedElsewhere bool) error {
	return s.Acquire("import-pool", OperationClasses, false, func() error {
		if err := s.requireUnstarted(); err != nil {
			return err
		}
		if err := s.chooseStorage(choice); err != nil {
			return err
		}
		if err := s.storage(true, s.Cfg.CommandTimeout).AdoptPool(s.Cfg.StoragePool.String(), usedElsewhere); err != nil {
			return err
		}
		return s.saveStorageChoice()
	})
}

// requireUnstarted refuses to prepare storage once a first start has begun.
func (s *Setup) requireUnstarted() error {
	view, _, err := s.loadJournal()
	if err != nil {
		return err
	}
	if _, err := os.Lstat(s.Cfg.StatePath); err == nil || (view != nil && view.Status != "cancelled") {
		return setupErrorf("First-start already started; recover the original plan instead of creating another")
	}
	return nil
}

func (s *Setup) datasetExists(timeout time.Duration) (bool, error) {
	return s.storage(false, timeout).VolumePresent(s.Cfg.StorageVolume.String())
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
		unit = nascommon.StorageHostUnitPrefix + hex.EncodeToString(random) + ".service"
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
func (s *Setup) validateStorageRequest(request setupconfig.Storage, confirmed []string, allowDestructive bool) (storageCheck, error) {
	exists, err := s.poolPresentOrAbsent()
	if err != nil {
		return storageCheck{}, err
	}
	if exists {
		return storageCheck{poolPresent: true}, nil
	}
	if !request.CreatePool {
		return storageCheck{}, setupErrorf("ZFS pool %s does not exist. Select disks for a new pool, or import an existing one.", s.Cfg.StoragePool.String())
	}
	devices := append([]string(nil), request.Devices...)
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
		identity, err := storage.ReadIdentity(s.Cfg.SysBlockRoot, underlying[number], storage.FormatNumber(number))
		if err != nil {
			return storageCheck{}, setupErrorf("Unable to capture storage device identity: %v", err)
		}
		snapshot = append(snapshot, identity)
	}
	if err := s.requireUsableDisks(request.Topology, snapshot); err != nil {
		return storageCheck{}, err
	}
	return storageCheck{observed: storageplanrule.Observe(snapshot)}, nil
}

// requireUsableDisks refuses a layout that the backend cannot build on these
// disks, before anything is erased.
func (s *Setup) requireUsableDisks(topology string, devices []setuprule.DeviceIdentity) error {
	disks := make([]storageplanrule.Disk, 0, len(devices))
	for _, device := range devices {
		zones, err := storage.ReadZones(s.Cfg.SysBlockRoot, device.MajorMinor)
		if err != nil {
			return setupErrorf("Unable to read the zone model of %s: %v", device.Path, err)
		}
		sectors, err := strconv.Atoi(device.Size)
		if err != nil {
			return setupErrorf("Unable to read the size of %s: %v", device.Path, err)
		}
		disks = append(disks, storageplanrule.Disk{Zones: zones, Sectors: sectors})
	}
	verdict, at := storageplanrule.AllowPool(s.Cfg.StorageBackend, topology, disks)
	switch verdict {
	case storageplanrule.PoolAllowed:
		return nil
	case storageplanrule.DiskHostManaged, storageplanrule.DiskZonesUnknown, storageplanrule.SizesDiffer:
		return setupErrorf("%s cannot be used for the pool: %s", devices[at].Path, storage.Explain(verdict))
	case storageplanrule.BackendUnknown, storageplanrule.LayoutRefused, storageplanrule.LayoutUnsafe:
	case storageplanrule.PoolBusy, storageplanrule.DiskTooSmall, storageplanrule.GroupDegraded, storageplanrule.WeakerThanPool:
		// Only for changes of an existing pool.
	}
	return setupErrorf("The pool cannot be created: %s", storage.Explain(verdict))
}

func (s *Setup) storageDeviceInventory() ([]storage.Device, error) {
	rows, err := s.storage(true, s.Cfg.CommandTimeout).Devices(s.Cfg.SysBlockRoot)
	if err != nil {
		return nil, setupErrorf("Unable to validate storage device inventory: %v", err)
	}
	return rows, nil
}

func (s *Setup) validateUnusedDevices(devices map[uint64]string, order []uint64) error {
	rows, err := s.storageDeviceInventory()
	if err != nil {
		return err
	}
	inventory := map[string]storage.Device{}
	for _, row := range rows {
		inventory[row.Identity] = row
	}
	for _, number := range order {
		identity := storage.FormatNumber(number)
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
	cipher, err := s.storage(true, 0).VolumeEncryption(s.Cfg.StorageVolume.String())
	return err != nil || cipher != ""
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
		Pool: s.Cfg.StoragePool, Dataset: s.Cfg.StorageVolume, Root: s.Cfg.StorageRoot, CreationRequest: request,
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
		if _, err := s.runRoot([]string{"systemctl", "start", "nas-storage-unlock.service"}, RunOpts{}); err != nil {
			return runtimePrepared{}, err
		}
	}
	// Record after unlock so encrypted Btrfs pools (whose LUKS2 mappers open
	// during unlock) are visible; the later setup activation syncs the record to
	// KeePassXC. Only recovery needs it and its timer retries, so setup continues.
	if err := s.recordStorage(true); err != nil {
		s.progress("The layout of the pool was not recorded: %v", err)
	}
	if _, err := s.runStorageHost([]string{"nas-storage", "mount-check"}, RunOpts{}, ""); err != nil {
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
	check, err := s.runStorageHost([]string{"nas-storage", "mount-check"}, RunOpts{NoCheck: true}, "")
	return err == nil && check.ReturnCode == 0
}

func (s *Setup) storageRuntimeReady() bool {
	if !s.storageReady() {
		return false
	}
	info, err := os.Stat(filepath.Join(s.Cfg.StorageRoot, "nas-control"))
	if err != nil || !info.IsDir() {
		return false
	}
	desired, err := os.Stat(s.Cfg.ManagedServicesDesired)
	return err == nil && (desired.IsDir() || desired.Mode().IsRegular())
}
