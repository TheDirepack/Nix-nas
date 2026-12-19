package nassetup

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// decodeStrict decodes exactly one JSON document and rejects unknown fields
// and trailing data. It is for documents this package owns.
func decodeStrict(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

// decodeLenient decodes one JSON document and ignores unknown fields; it is
// for the output of other tools, which may add fields.
func decodeLenient(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON document")
	}
	return nil
}

// jsonObject requires raw to be a JSON object and keeps it verbatim.
func jsonObject(raw string) (json.RawMessage, error) {
	var fields map[string]json.RawMessage
	if err := decodeLenient([]byte(raw), &fields); err != nil || fields == nil {
		return nil, errors.New("not a JSON object")
	}
	return json.RawMessage(raw), nil
}

type creationRequest struct {
	Topology    string   `json:"topology"`
	Devices     []string `json:"devices"`
	Ashift      int      `json:"ashift"`
	WipeDevices bool     `json:"wipeDevices"`
}

type storageResult struct {
	Pool                       PoolName         `json:"pool"`
	Dataset                    DatasetName      `json:"dataset"`
	Root                       string           `json:"root"`
	CreationRequest            *creationRequest `json:"creationRequest"`
	CreatedPool                bool             `json:"createdPool"`
	CreatedDataset             bool             `json:"createdDataset"`
	Encrypted                  bool             `json:"encrypted"`
	RecoveredAfterVerification bool             `json:"recoveredAfterVerification,omitempty"`
}

// storageHelperResult is the exact reply of nas-setup-storage.
type storageHelperResult struct {
	CreatedPool    *bool `json:"createdPool"`
	CreatedDataset *bool `json:"createdDataset"`
}

type authorityChecks struct {
	KeepassDatabase bool  `json:"keepassDatabase"`
	Pool            bool  `json:"pool"`
	Dataset         bool  `json:"dataset"`
	Identity        *bool `json:"identity"`
	ManagedServices *bool `json:"managedServices"`
	Shares          bool  `json:"shares"`
}

type authorityHealth struct {
	OK     bool            `json:"ok"`
	Checks authorityChecks `json:"checks"`
}

type databaseReport struct {
	Path   string `json:"path"`
	Result string `json:"result"`
}

type adminReport struct {
	Username Username `json:"username"`
	Name     string   `json:"name"`
	Email    string   `json:"email"`
}

// setupReport is the persisted completion state of first start.
type setupReport struct {
	SchemaVersion        int               `json:"schemaVersion"`
	Status               string            `json:"status"`
	PlanDigest           PlanDigest        `json:"planDigest"`
	CompletedAt          int64             `json:"completedAt"`
	DurationSeconds      int64             `json:"durationSeconds"`
	Database             databaseReport    `json:"database"`
	LocalAdministrator   adminReport       `json:"localAdministrator"`
	Storage              storageResult     `json:"storage"`
	IdentityBootstrap    json.RawMessage   `json:"identityBootstrap"`
	IdentityRuntimeToken tokensInstalled   `json:"identityRuntimeToken"`
	Accounts             json.RawMessage   `json:"accounts"`
	ShareDirectories     []string          `json:"shareDirectories"`
	Syncthing            json.RawMessage   `json:"syncthing"`
	Services             map[string]string `json:"services"`
	Identity             json.RawMessage   `json:"identity"`
	Preflight            bool              `json:"preflight"`
	Journal              string            `json:"journal"`
}

// stable is the report without the fields that change on every resume.
func (r setupReport) stable() setupReport {
	r.CompletedAt, r.DurationSeconds = 0, 0
	return r
}

// firstStartStatus is the non-secret status published for Cockpit and systemd.
type firstStartStatus struct {
	SchemaVersion                   int              `json:"schemaVersion"`
	Status                          string           `json:"status"`
	ConfigPath                      string           `json:"configPath"`
	Message                         string           `json:"message,omitempty"`
	PlanDigest                      string           `json:"planDigest,omitempty"`
	PreviousPlanDigest              string           `json:"previousPlanDigest,omitempty"`
	CompletedAt                     *int64           `json:"completedAt,omitempty"`
	ProvisioningComplete            bool             `json:"provisioningComplete,omitempty"`
	Verification                    string           `json:"verification,omitempty"`
	ProtectedServicesActive         *bool            `json:"protectedServicesActive,omitempty"`
	AuthorityHealth                 *authorityHealth `json:"authorityHealth,omitempty"`
	SetupJournal                    *journalSummary  `json:"setupJournal,omitempty"`
	RequiresPassword                bool             `json:"requiresPassword,omitempty"`
	RequiresDestructiveConfirmation *bool            `json:"requiresDestructiveConfirmation,omitempty"`
	Storage                         *statusStorage   `json:"storage,omitempty"`
	AccountCount                    *int             `json:"accountCount,omitempty"`
	ServiceCount                    *int             `json:"serviceCount,omitempty"`
	RunPreflight                    *bool            `json:"runPreflight,omitempty"`
}

type statusDeviceIdentity struct {
	Path       string `json:"path"`
	MajorMinor string `json:"majorMinor"`
	DiskSeq    string `json:"diskSeq"`
	Size       string `json:"size"`
}

type statusStorage struct {
	Pool             PoolName               `json:"pool"`
	Dataset          DatasetName            `json:"dataset"`
	PoolPresent      bool                   `json:"poolPresent"`
	CreatePool       bool                   `json:"createPool"`
	Topology         string                 `json:"topology"`
	Devices          []string               `json:"devices"`
	DeviceIdentities []statusDeviceIdentity `json:"deviceIdentities,omitempty"`
	WipeDevices      bool                   `json:"wipeDevices"`
	Ashift           int                    `json:"ashift"`
}

// exportedAccount is the nas-identity-sync export of one Authentik account.
type exportedAccount struct {
	Username   string                     `json:"username"`
	Name       string                     `json:"name"`
	Email      string                     `json:"email"`
	Active     bool                       `json:"active"`
	Groups     []Group                    `json:"groups"`
	Attributes map[string]json.RawMessage `json:"attributes"`
}

// serviceCatalog is the Managed Services V2 status document.
type serviceCatalog struct {
	Services []catalogService `json:"services"`
}

type catalogService struct {
	ID            string   `json:"id"`
	Available     bool     `json:"available"`
	AllowedModes  []string `json:"allowedModes"`
	RequestedMode string   `json:"requestedMode"`
}

// retirementProof is the identity-sync proof that the setup application is gone.
type retirementProof struct {
	Slug    string `json:"slug"`
	Absent  bool   `json:"absent"`
	Removed bool   `json:"removed"`
}

func (p retirementProof) retired() bool {
	return p.Slug == SetupApplicationSlug && (p.Absent || p.Removed)
}
