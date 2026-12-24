package identity

import (
	"encoding/json"
	"net/http"

	"github.com/TheDirepack/Nix-nas/go/internal/identityplan"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

// ObservedFolder is a folder as Syncthing reports it.
type ObservedFolder struct {
	ID                    string         `json:"id"`
	Label                 string         `json:"label"`
	Path                  string         `json:"path"`
	Type                  string         `json:"type"`
	Devices               []FolderDevice `json:"devices"`
	IgnorePerms           bool           `json:"ignorePerms"`
	FSWatcherEnabled      bool           `json:"fsWatcherEnabled"`
	RescanIntervalS       int            `json:"rescanIntervalS"`
	PullerMaxPendingKiB   int            `json:"pullerMaxPendingKiB"`
	ScanProgressIntervalS int            `json:"scanProgressIntervalS"`
	Versioning            Versioning     `json:"versioning"`
}

// ObservedDevice is a device as Syncthing reports it.
type ObservedDevice struct {
	DeviceID          DeviceID `json:"deviceID"`
	Name              string   `json:"name"`
	Addresses         []string `json:"addresses"`
	AutoAcceptFolders bool     `json:"autoAcceptFolders"`
	NumConnections    int      `json:"numConnections"`
}

// SyncthingAPI is the typed subset of the Syncthing REST API the reconciler
// uses. Every method that changes Syncthing takes the approval that
// identityplan issued for exactly that request.
type SyncthingAPI interface {
	Folders() ([]ObservedFolder, error)
	Devices() ([]ObservedDevice, error)
	PutDevice(*identityplan.Approval, SyncthingDevice) error
	PutFolder(*identityplan.Approval, SyncthingFolder) error
	DeleteFolder(*identityplan.Approval) error
	LocalDevice() (DeviceID, error)
	DeleteDevice(*identityplan.Approval) error
	RestartRequired() (bool, error)
	Restart(*identityplan.Approval) error
}

// SyncthingClient talks to one pinned Syncthing instance.
type SyncthingClient struct {
	base    identityrule.Endpoint
	http    *httpDoer
	readKey func() (secret.APIToken, error)
}

// NewSyncthingClient builds a client for the endpoint pinned in cfg.
func NewSyncthingClient(cfg Config) *SyncthingClient {
	return &SyncthingClient{base: cfg.SyncthingURL, http: newHTTPDoer(),
		readKey: func() (secret.APIToken, error) { return syncthingKey(cfg) }}
}

// get reads. It is the only path to Syncthing that needs no approval.
func (c *SyncthingClient) get(path string) (json.RawMessage, error) {
	return c.request(path, http.MethodGet, nil)
}

// write sends a mutating request. Only a target taken from an approval
// reaches it.
func (c *SyncthingClient) write(target identityplan.Target, path, method string, body any) error {
	if target.Kind() == identityplan.NoKind {
		return errNoApproval
	}
	_, err := c.request(path, method, body)
	return err
}

func (c *SyncthingClient) request(path, method string, body any) (json.RawMessage, error) {
	if c.base.IsZero() {
		return nil, syncErr("Syncthing endpoint is unavailable")
	}
	key, err := c.readKey()
	if err != nil {
		return nil, err
	}
	defer key.Secret().Destroy()
	return c.http.JSON(c.base, path, method, body, credential{header: "X-API-Key", token: key})
}

func listJSON[T any](c *SyncthingClient, path, label string) ([]T, error) {
	raw, err := c.get(path)
	if err != nil {
		return nil, err
	}
	var items []T
	if err := decodeLenient(raw, &items); err != nil || items == nil {
		return nil, syncErr("Syncthing %s configuration did not return a valid list", label)
	}
	return items, nil
}

// Folders lists configured folders.
func (c *SyncthingClient) Folders() ([]ObservedFolder, error) {
	return listJSON[ObservedFolder](c, "/rest/config/folders", "folder")
}

// Devices lists configured devices.
func (c *SyncthingClient) Devices() ([]ObservedDevice, error) {
	return listJSON[ObservedDevice](c, "/rest/config/devices", "device")
}

// PutDevice creates or replaces the approved device.
func (c *SyncthingClient) PutDevice(ap *identityplan.Approval, device SyncthingDevice) error {
	target, err := take(ap, identityplan.PutDevice)
	if err == nil && device.DeviceID.String() != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return err
	}
	return c.write(target, "/rest/config/devices/"+target.Subject(), http.MethodPut, device)
}

// PutFolder creates or replaces the approved folder.
func (c *SyncthingClient) PutFolder(ap *identityplan.Approval, folder SyncthingFolder) error {
	target, err := take(ap, identityplan.PutFolder)
	if err == nil && folder.ID.String() != target.Subject() {
		err = errMismatch
	}
	if err != nil {
		return err
	}
	return c.write(target, "/rest/config/folders/"+target.Subject(), http.MethodPut, folder)
}

// DeleteFolder removes the approved folder.
func (c *SyncthingClient) DeleteFolder(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.DeleteFolder)
	if err != nil {
		return err
	}
	return c.write(target, "/rest/config/folders/"+target.Subject(), http.MethodDelete, nil)
}

// DeleteDevice removes the approved device.
func (c *SyncthingClient) DeleteDevice(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.DeleteDevice)
	if err != nil {
		return err
	}
	return c.write(target, "/rest/config/devices/"+target.Subject(), http.MethodDelete, nil)
}

// LocalDevice returns the device Syncthing itself runs as, which it adds to
// every folder.
func (c *SyncthingClient) LocalDevice() (DeviceID, error) {
	raw, err := c.get("/rest/system/status")
	if err != nil {
		return DeviceID{}, err
	}
	var status struct {
		MyID DeviceID `json:"myID"`
	}
	if err := decodeLenient(raw, &status); err != nil || status.MyID.s == "" {
		return DeviceID{}, syncErr("Syncthing did not report its own device ID")
	}
	return status.MyID, nil
}

// RestartRequired reports whether Syncthing needs a restart.
func (c *SyncthingClient) RestartRequired() (bool, error) {
	raw, err := c.get("/rest/config/restart-required")
	if err != nil {
		return false, err
	}
	var status struct {
		RequiresRestart bool `json:"requiresRestart"`
	}
	if err := decodeLenient(raw, &status); err != nil {
		return false, syncErr("Syncthing restart-required status is malformed")
	}
	return status.RequiresRestart, nil
}

// Restart restarts Syncthing once its reading shows that it must.
func (c *SyncthingClient) Restart(ap *identityplan.Approval) error {
	target, err := take(ap, identityplan.Restart)
	if err != nil {
		return err
	}
	return c.write(target, "/rest/system/restart", http.MethodPost, nil)
}
