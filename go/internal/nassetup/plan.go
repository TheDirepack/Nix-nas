package nassetup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// readConfigSource reads one setup JSON object from a file or, for "-", stdin.
func (s *Setup) readConfigSource(source string) (*setupconfig.Config, error) {
	var raw []byte
	var err error
	if source == "-" {
		raw, err = io.ReadAll(s.Stdin)
	} else {
		// #nosec G304 -- source is an operator-selected first-run configuration file.
		raw, err = os.ReadFile(source)
	}
	if err != nil {
		return nil, setupErrorf("Unable to read setup JSON from %s: %v", source, err)
	}
	config, err := setupconfig.ParseConfig(string(raw))
	if err != nil {
		return nil, setupErrorf("Unable to read setup JSON from %s: %v", source, err)
	}
	return config, nil
}

type canonicalAccount struct {
	Username      Username                   `json:"username"`
	Name          string                     `json:"name"`
	Email         string                     `json:"email"`
	Active        bool                       `json:"active"`
	Groups        []Group                    `json:"groups"`
	Attributes    map[string]json.RawMessage `json:"attributes"`
	PasswordInput bool                       `json:"passwordInput"`
}

type canonicalStorage struct {
	Pool        PoolName                   `json:"pool"`
	Dataset     DatasetName                `json:"dataset"`
	Root        string                     `json:"root"`
	Encryption  bool                       `json:"encryption"`
	CreatePool  bool                       `json:"createPool"`
	Devices     []setuprule.DeviceIdentity `json:"devices"`
	Topology    string                     `json:"topology"`
	WipeDevices bool                       `json:"wipeDevices"`
	Ashift      int                        `json:"ashift"`
}

// canonicalPlan is the reviewable, secret-free form of a plan that the
// confirmation digest covers.
type canonicalPlan struct {
	SchemaVersion                    int                `json:"schemaVersion"`
	Storage                          canonicalStorage   `json:"storage"`
	Accounts                         []canonicalAccount `json:"accounts"`
	DeactivateMissingManagedAccounts bool               `json:"deactivateMissingManagedAccounts"`
	Services                         map[string]string  `json:"services"`
	RunPreflight                     bool               `json:"runPreflight"`
}

// canonicalSetupPlan renders config with the storage devices by path. With
// captureDisks it also records the identity the kernel gave each disk. Those
// numbers change on every boot, so only a review that is confirmed before the
// disks are overwritten may contain them.
func (s *Setup) canonicalSetupPlan(config *setupconfig.Config, captureDisks bool) (canonicalPlan, error) {
	devices := []setuprule.DeviceIdentity{}
	if config.Storage.CreatePool {
		for _, path := range config.Storage.Devices {
			devices = append(devices, setuprule.DeviceIdentity{Path: path})
		}
		if captureDisks {
			captured, err := s.canonicalStorageDevices(config.Storage.Devices)
			if err != nil {
				return canonicalPlan{}, err
			}
			devices = captured
		}
	}
	plan := canonicalPlan{
		SchemaVersion: setupconfig.SchemaVersion,
		Storage: canonicalStorage{
			Pool: s.Cfg.ZFSPool, Dataset: s.Cfg.ZFSDataset, Root: s.Cfg.ZFSRoot, Encryption: s.Cfg.ZFSEncryption,
			CreatePool: config.Storage.CreatePool, Devices: devices,
			Topology: config.Storage.Topology, WipeDevices: config.Storage.WipeDevices, Ashift: config.Storage.Ashift,
		},
		Accounts:                         []canonicalAccount{},
		DeactivateMissingManagedAccounts: config.DeactivateMissingManagedAccounts,
		Services:                         map[string]string{},
		RunPreflight:                     config.RunPreflight,
	}
	for id, mode := range config.Services {
		plan.Services[id] = mode
	}
	for _, account := range config.Accounts {
		item, err := planFromConfig(account)
		if err != nil {
			return canonicalPlan{}, err
		}
		plan.Accounts = append(plan.Accounts, canonicalAccount{
			item.Username, item.Name, item.Email, item.Active, nonNilGroups(item.Groups), item.Attributes,
			account.PasswordFile != nil && *account.PasswordFile != "",
		})
	}
	return plan, nil
}

func nonNilGroups(groups []Group) []Group {
	if groups == nil {
		return []Group{}
	}
	return groups
}

func sha256Hex(value any) (string, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", err
	}
	sum := sha256.Sum256(buffer.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// canonicalStorageDevices captures the identity of every configured disk.
func (s *Setup) canonicalStorageDevices(paths []string) ([]setuprule.DeviceIdentity, error) {
	devices := make([]setuprule.DeviceIdentity, 0, len(paths))
	for _, path := range paths {
		info, err := s.Stat(path)
		if err != nil {
			return nil, setupErrorf("Unable to inspect reviewed storage device %s: %v", path, err)
		}
		if !info.IsBlock {
			return nil, setupErrorf("Reviewed storage path is not a block device: %s", path)
		}
		identity, err := s.storageDeviceIdentity(path, info.Rdev)
		if err != nil {
			return nil, setupErrorf("Unable to capture reviewed storage device identity for %s: %v", path, err)
		}
		devices = append(devices, identity)
	}
	return devices, nil
}

func (s *Setup) setupPlan(config *setupconfig.Config, captureDisks bool) (canonicalPlan, PlanDigest, error) {
	plan, err := s.canonicalSetupPlan(config, captureDisks)
	if err != nil {
		return canonicalPlan{}, PlanDigest{}, err
	}
	digest, err := sha256Hex(plan)
	if err != nil {
		return canonicalPlan{}, PlanDigest{}, err
	}
	value, err := NewPlanDigest(digest)
	return plan, value, err
}

// configurationDigest identifies the configuration itself. It survives a reboot
// and a replaced disk, so the journal and the completion state record it.
func (s *Setup) configurationDigest(config *setupconfig.Config) (PlanDigest, error) {
	_, digest, err := s.setupPlan(config, false)
	return digest, err
}

func (s *Setup) requireConfirmedPlan(config *setupconfig.Config, supplied PlanDigest, captureDisks bool) (canonicalPlan, error) {
	reviewed, expected, err := s.setupPlan(config, captureDisks)
	if err != nil {
		return canonicalPlan{}, err
	}
	if !expected.Equal(supplied) {
		return canonicalPlan{}, setupErrorf("The confirmed first-start plan digest no longer matches the normalized configuration; refresh Cockpit and review it again")
	}
	return reviewed, nil
}

// approveStorage authorizes the disks a new pool would overwrite. The
// reviewed identities come from the confirmed plan and the observed ones from
// the recheck; an existing pool approves none.
func (s *Setup) approveStorage(reviewed []setuprule.DeviceIdentity, check storageCheck, createPool bool, args FirstRunArgs, started bool) (setuprule.ApprovedDevices, error) {
	approved, verdict := firststartrule.Authorize(check.poolPresent, createPool, firststartrule.Review(reviewed), check.observed,
		args.ConfirmStorageDevice, args.AllowDestructiveStorage, started)
	switch verdict {
	case firststartrule.Reuse, firststartrule.Create:
		return approved, nil
	case firststartrule.Unconfirmed:
		return setuprule.ApprovedDevices{}, setupErrorf(storageUnconfirmed)
	case firststartrule.NotDestructive:
		return setuprule.ApprovedDevices{}, setupErrorf(storageNotDestructive)
	case firststartrule.AlreadyStarted:
		return setuprule.ApprovedDevices{}, setupErrorf("Recover or import the original ZFS pool %s; setup will not recreate it", s.Cfg.ZFSPool)
	case firststartrule.Repeated:
		return setuprule.ApprovedDevices{}, setupErrorf("The storage plan names the same disk twice")
	case firststartrule.NoPool:
		return setuprule.ApprovedDevices{}, setupErrorf("ZFS pool %s does not exist. Configure storage.createPool/devices or create/import it before setup.", s.Cfg.ZFSPool)
	case firststartrule.Empty, firststartrule.Changed:
	}
	return setuprule.ApprovedDevices{}, setupErrorf("The storage devices changed after the plan was confirmed; refresh Cockpit and review the plan again")
}

// FirstRunArgs are the execution controls of a first run. The choices that
// shape the result are part of the journal fingerprint; the confirmations are
// given again on every attempt and are not.
type FirstRunArgs struct {
	Config                  string
	KeepassPasswordStdin    bool
	CreateDatabase          bool
	ConfirmStorageDevice    []string
	AllowDestructiveStorage bool
	EncryptStorage          bool
	ConfirmPlanDigest       PlanDigest
	SkipPreflight           bool
	ConfirmPasswordReapply  bool

	// KeepassPassword and Administrator arrive pre-validated from the
	// first-start job or --secret-payload-stdin.
	KeepassPassword *secret.StrongKeePassPassword
	Administrator   *setupconfig.Administrator
}

// setupFingerprint binds a journal to the configuration and the choices it was
// started with.
func setupFingerprint(configuration PlanDigest, args FirstRunArgs) (string, error) {
	return sha256Hex(struct {
		FingerprintVersion int        `json:"fingerprintVersion"`
		Configuration      PlanDigest `json:"configuration"`
		CreateDatabase     bool       `json:"createDatabase"`
		EncryptStorage     bool       `json:"encryptStorage"`
		SkipPreflight      bool       `json:"skipPreflight"`
	}{4, configuration, args.CreateDatabase, args.EncryptStorage, args.SkipPreflight})
}

func accountPasswords(plan *accountPlan) []secret.AccountPassword {
	var inputs []secret.AccountPassword
	for _, account := range plan.Accounts {
		if account.Password != nil {
			inputs = append(inputs, secret.AccountPassword{Username: account.Username.String(), Password: *account.Password})
		}
	}
	return inputs
}

// passwordVerifier is the salted verifier of the passwords a run started with.
func passwordVerifier(plan *accountPlan, keepass secret.KeePassPassword) (secret.Verifier, error) {
	verifier, err := secret.NewVerifier(keepass, accountPasswords(plan))
	if err != nil {
		return secret.Verifier{}, setupErrorf("Unable to derive the password verifier: %v", err)
	}
	return verifier, nil
}

func verifierMatches(v secret.Verifier, plan *accountPlan, keepass secret.KeePassPassword) (bool, error) {
	matched, err := v.Matches(keepass, accountPasswords(plan))
	if err != nil {
		return false, setupErrorf("Unable to check the password verifier: %v", err)
	}
	return matched, nil
}
