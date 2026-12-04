package nassetup

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"

	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setupconfig"
	"github.com/TheDirepack/Nix-nas/go/internal/setupkp"
)

// readConfigSource reads one setup JSON object from a file or, for "-", stdin.
func (s *Setup) readConfigSource(source string) (*setupconfig.Config, error) {
	var raw []byte
	var err error
	if source == "-" {
		raw, err = readAll(s.Stdin)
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
	Pool        PoolName    `json:"pool"`
	Dataset     DatasetName `json:"dataset"`
	Root        string      `json:"root"`
	Encryption  bool        `json:"encryption"`
	CreatePool  bool        `json:"createPool"`
	Devices     []string    `json:"devices"`
	Topology    string      `json:"topology"`
	WipeDevices bool        `json:"wipeDevices"`
	Ashift      int         `json:"ashift"`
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

func (s *Setup) canonicalSetupPlan(config *setupconfig.Config) (canonicalPlan, error) {
	plan := canonicalPlan{
		SchemaVersion: setupconfig.SchemaVersion,
		Storage: canonicalStorage{
			Pool: s.Cfg.ZFSPool, Dataset: s.Cfg.ZFSDataset, Root: s.Cfg.ZFSRoot, Encryption: s.Cfg.ZFSEncryption,
			CreatePool: config.Storage.CreatePool, Devices: append([]string{}, config.Storage.Devices...),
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

func (s *Setup) setupPlanDigest(config *setupconfig.Config) (PlanDigest, error) {
	plan, err := s.canonicalSetupPlan(config)
	if err != nil {
		return PlanDigest{}, err
	}
	digest, err := sha256Hex(plan)
	if err != nil {
		return PlanDigest{}, err
	}
	return NewPlanDigest(digest)
}

func (s *Setup) requireConfirmedPlan(config *setupconfig.Config, supplied PlanDigest) (PlanDigest, error) {
	expected, err := s.setupPlanDigest(config)
	if err != nil {
		return PlanDigest{}, err
	}
	if !expected.Equal(supplied) {
		return PlanDigest{}, setupErrorf("The confirmed first-start plan digest no longer matches the normalized configuration; refresh Cockpit and review it again")
	}
	return expected, nil
}

// FirstRunArgs are the execution controls of a first run. They are part of
// the journal fingerprint so a resume cannot silently change them.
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

// setupFingerprint fingerprints the non-secret request.
func (s *Setup) setupFingerprint(config *setupconfig.Config, args FirstRunArgs) (string, error) {
	digest, err := s.setupPlanDigest(config)
	if err != nil {
		return "", err
	}
	devices := append([]string{}, args.ConfirmStorageDevice...)
	sort.Strings(devices)
	return sha256Hex(struct {
		SchemaVersion           int                 `json:"schemaVersion"`
		Config                  *setupconfig.Config `json:"config"`
		PlanDigest              PlanDigest          `json:"planDigest"`
		FingerprintVersion      int                 `json:"fingerprintVersion"`
		CreateDatabase          bool                `json:"createDatabase"`
		ConfirmedStorageDevices []string            `json:"confirmedStorageDevices"`
		AllowDestructiveStorage bool                `json:"allowDestructiveStorage"`
		EncryptStorage          bool                `json:"encryptStorage"`
		SkipPreflight           bool                `json:"skipPreflight"`
	}{setupconfig.SchemaVersion, config, digest, 3, args.CreateDatabase, devices,
		args.AllowDestructiveStorage, args.EncryptStorage, args.SkipPreflight})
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

// journalVerifier is the salted scrypt verifier recorded in the journal.
type journalVerifier struct {
	Algorithm string `json:"algorithm"`
	Salt      string `json:"salt"`
	Digest    string `json:"digest"`
}

// passwordVerifier is the salted verifier of the passwords a run started with.
func passwordVerifier(plan *accountPlan, keepass secret.KeePassPassword) (journalVerifier, error) {
	verifier, err := secret.NewVerifier(keepass, accountPasswords(plan))
	if err != nil {
		return journalVerifier{}, setupErrorf("Unable to derive the password verifier: %v", err)
	}
	if verifier.Algorithm != PasswordVerifierAlgorithm {
		return journalVerifier{}, setupErrorf("The password verifier has an unexpected algorithm")
	}
	return journalVerifier{verifier.Algorithm, verifier.Salt, verifier.Digest}, nil
}

func (v journalVerifier) matches(plan *accountPlan, keepass secret.KeePassPassword) (bool, error) {
	record := setupkp.StoredVerifier{Algorithm: v.Algorithm, Salt: v.Salt, Digest: v.Digest}
	matched, err := record.Verifier().Matches(keepass, accountPasswords(plan))
	if err != nil {
		return false, setupErrorf("Unable to check the password verifier: %v", err)
	}
	return matched, nil
}
