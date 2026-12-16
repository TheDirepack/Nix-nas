// Package setupconfig validates and normalizes the setup configuration, the
// first-start job request and the secret inputs that setup consumes. It ports
// services/nas_setup_config.py and services/nas_setup_first_start.py.
//
// Parsing is pure: file ownership and size checks for the privileged
// first-start job stay with the caller. Secret values are returned as
// secret.Secret or secret.StrongKeePassPassword and never appear in errors.
package setupconfig

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/syncthing"
)

// SchemaVersion is the only supported setup configuration schema.
const SchemaVersion = 2

// Service lifecycle modes accepted in Config.Services.
const (
	ModeOff      = "off"
	ModeOnDemand = "on-demand"
	ModeAlways   = "always"
)

var (
	serviceModes = []string{ModeAlways, ModeOff, ModeOnDemand}

	// topologyMinimum is the least device count per ZFS topology.
	topologyMinimum = map[string]int{"single": 1, "stripe": 2, "mirror": 2, "raidz1": 3, "raidz2": 4, "raidz3": 5}
)

// SetupError is an expected setup or configuration failure.
type SetupError struct{ Msg string }

// Error returns the message.
func (e *SetupError) Error() string { return e.Msg }

func setupErrorf(format string, args ...any) error {
	return &SetupError{Msg: fmt.Sprintf(format, args...)}
}

// Storage is the normalized storage section.
type Storage struct {
	CreatePool  bool     `json:"createPool"`
	Devices     []string `json:"devices"`
	Topology    string   `json:"topology"`
	WipeDevices bool     `json:"wipeDevices"`
	Ashift      int      `json:"ashift"`
}

// Account is a normalized setup account. Attributes holds the caller's
// attributes with Syncthing devices canonicalized under "nasSyncthingDevices"
// as []syncthing.Device.
type Account struct {
	Username     string         `json:"username"`
	Name         string         `json:"name"`
	Email        string         `json:"email"`
	Active       bool           `json:"active"`
	Groups       []string       `json:"groups"`
	PasswordFile *string        `json:"passwordFile"`
	Attributes   map[string]any `json:"attributes"`
}

// Config is the normalized setup configuration.
type Config struct {
	SchemaVersion                    int               `json:"schemaVersion"`
	Storage                          Storage           `json:"storage"`
	Accounts                         []Account         `json:"accounts"`
	Services                         map[string]string `json:"services"`
	DeactivateMissingManagedAccounts bool              `json:"deactivateMissingManagedAccounts"`
	RunPreflight                     bool              `json:"runPreflight"`
}

// object is a decoded JSON object. Inputs come from nascommon.JSONLoads.
type object = map[string]any

func field(m object, key string, fallback any) any {
	if v, ok := m[key]; ok {
		return v
	}
	return fallback
}

func boolean(value any, label string, fallback bool) (bool, error) {
	if value == nil {
		return fallback, nil
	}
	b, ok := value.(bool)
	if !ok {
		return false, setupErrorf("%s must be true or false", label)
	}
	return b, nil
}

func nonEmptyString(value any, label string) (string, error) {
	s, ok := value.(string)
	if !ok || nascommon.PyStrip(s) == "" {
		return "", setupErrorf("%s must be a non-empty string", label)
	}
	return nascommon.PyStrip(s), nil
}

func integerValue(value any) (int, bool) {
	switch t := value.(type) {
	case int:
		return t, true
	case json.Number:
		if strings.ContainsAny(string(t), ".eE") {
			return 0, false
		}
		n, err := strconv.Atoi(string(t))
		return n, err == nil
	}
	return 0, false
}

func rejectUnknownFields(value object, allowed []string, label string) error {
	var unknown []string
	for key := range value {
		if !contains(allowed, key) {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return setupErrorf("%s contains unknown field(s): %s", label, strings.Join(unknown, ", "))
}

func contains(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}

func duplicates(items []string) []string {
	counts := map[string]int{}
	for _, item := range items {
		counts[item]++
	}
	var out []string
	for item, n := range counts {
		if n > 1 {
			out = append(out, item)
		}
	}
	sort.Strings(out)
	return out
}

// NormalizeAccount validates one accounts[index] entry. An active account that
// holds neither the administrator nor the guest role gets the user role; a
// disabled account collapses to the disabled role only.
func NormalizeAccount(raw any, index int) (Account, error) {
	fail := func(err error) (Account, error) { return Account{}, err }
	m, ok := raw.(object)
	if !ok {
		return fail(setupErrorf("accounts[%d] must be an object", index))
	}
	if _, present := m["password"]; present {
		return fail(setupErrorf("accounts[%d] contains plaintext password; use passwordFile or the account --password-stdin command", index))
	}
	if err := rejectUnknownFields(m, []string{"username", "name", "email", "active", "groups", "passwordFile", "attributes"}, fmt.Sprintf("accounts[%d]", index)); err != nil {
		return fail(err)
	}
	username, err := nonEmptyString(m["username"], fmt.Sprintf("accounts[%d].username", index))
	if err != nil {
		return fail(err)
	}
	if _, err := syncthing.ValidateUsername(username); err != nil {
		return fail(setupErrorf("accounts[%d].username is unsafe: %s", index, err))
	}
	if username == "akadmin" {
		return fail(setupErrorf("akadmin is Authentik's bootstrap account and is not managed by setup accounts"))
	}

	active, err := boolean(m["active"], fmt.Sprintf("accounts[%d].active", index), true)
	if err != nil {
		return fail(err)
	}
	name, err := nonEmptyString(field(m, "name", username), fmt.Sprintf("accounts[%d].name", index))
	if err != nil {
		return fail(err)
	}
	email, err := nonEmptyString(field(m, "email", username+"@invalid.local"), fmt.Sprintf("accounts[%d].email", index))
	if err != nil {
		return fail(err)
	}

	groupsRaw := field(m, "groups", []any{nascommon.UserGroup})
	list, ok := groupsRaw.([]any)
	if !ok {
		return fail(setupErrorf("accounts[%d].groups must be a list of base identity role names", index))
	}
	groups := nascommon.NewGroupSet()
	for _, item := range list {
		s, ok := item.(string)
		if !ok {
			return fail(setupErrorf("accounts[%d].groups must be a list of base identity role names", index))
		}
		if s = nascommon.PyStrip(s); s != "" {
			groups[s] = struct{}{}
		}
	}
	reserved := nascommon.ReservedGroups()
	var unknown []string
	for g := range groups {
		if !reserved.Has(g) {
			unknown = append(unknown, g)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fail(setupErrorf("accounts[%d] contains non-role group(s): %s; assign application.<service>.<capability> groups in Authentik after V2 reconciliation", index, strings.Join(unknown, ", ")))
	}
	if active {
		delete(groups, nascommon.DisabledGroup)
		if !groups.Has(nascommon.AdminGroup) && !groups.Has(nascommon.GuestGroup) {
			groups[nascommon.UserGroup] = struct{}{}
		}
	} else {
		if groups.Has(nascommon.AdminGroup) {
			return fail(setupErrorf("accounts[%d] cannot disable an account while granting %s", index, nascommon.AdminGroup))
		}
		groups = nascommon.NewGroupSet(nascommon.DisabledGroup)
	}

	var passwordFile *string
	if v := m["passwordFile"]; v != nil {
		path, err := nonEmptyString(v, fmt.Sprintf("accounts[%d].passwordFile", index))
		if err != nil {
			return fail(err)
		}
		if !strings.HasPrefix(path, "/") {
			return fail(setupErrorf("accounts[%d].passwordFile must be an absolute path", index))
		}
		passwordFile = &path
	}

	attributes := object{}
	if v, present := m["attributes"]; present {
		src, ok := v.(object)
		if !ok {
			return fail(setupErrorf("accounts[%d].attributes must be an object", index))
		}
		for k, val := range src {
			attributes[k] = val
		}
	}
	_, plural := attributes["nasSyncthingDevices"]
	_, singular := attributes["nasSyncthingDevice"]
	if plural && singular {
		return fail(setupErrorf("accounts[%d].attributes must not define both nasSyncthingDevices and nasSyncthingDevice", index))
	}
	if plural || singular {
		key := "nasSyncthingDevice"
		if plural {
			key = "nasSyncthingDevices"
		}
		rawDevices := attributes[key]
		delete(attributes, key)
		values, isList := rawDevices.([]any)
		if !isList {
			values = []any{rawDevices}
		}
		devices, err := syncthing.NormalizeDevices(values)
		if err != nil {
			return fail(setupErrorf("accounts[%d] has invalid Syncthing devices: %s", index, err))
		}
		attributes["nasSyncthingDevices"] = devices
	}

	return Account{
		Username:     username,
		Name:         name,
		Email:        email,
		Active:       active,
		Groups:       groups.Sorted(),
		PasswordFile: passwordFile,
		Attributes:   attributes,
	}, nil
}

func normalizeStorage(raw any) (Storage, error) {
	m, ok := raw.(object)
	if !ok {
		return Storage{}, setupErrorf("storage must be an object")
	}
	if err := rejectUnknownFields(m, []string{"createPool", "devices", "topology", "wipeDevices", "ashift"}, "storage"); err != nil {
		return Storage{}, err
	}
	const devicesMessage = "storage.devices must be a list of absolute /dev paths"
	list, ok := field(m, "devices", []any{}).([]any)
	if !ok {
		return Storage{}, setupErrorf(devicesMessage)
	}
	for _, item := range list {
		if _, ok := item.(string); !ok {
			return Storage{}, setupErrorf(devicesMessage)
		}
	}
	devices := make([]string, 0, len(list))
	for i, item := range list {
		device, err := nonEmptyString(item, fmt.Sprintf("storage.devices[%d]", i))
		if err != nil {
			return Storage{}, err
		}
		devices = append(devices, device)
	}
	for _, device := range devices {
		if !strings.HasPrefix(device, "/dev/") {
			return Storage{}, setupErrorf("Every storage.devices entry must be an absolute /dev path")
		}
	}
	for _, device := range devices {
		if contains(strings.Split(device, "/"), "..") {
			return Storage{}, setupErrorf("storage.devices must not contain parent-directory traversal")
		}
	}
	if repeated := duplicates(devices); len(repeated) > 0 {
		return Storage{}, setupErrorf("Duplicate storage devices: %s", strings.Join(repeated, ", "))
	}

	topology, err := nonEmptyString(field(m, "topology", "single"), "storage.topology")
	if err != nil {
		return Storage{}, err
	}
	required, known := topologyMinimum[topology]
	if !known {
		names := make([]string, 0, len(topologyMinimum))
		for name := range topologyMinimum {
			names = append(names, name)
		}
		sort.Strings(names)
		return Storage{}, setupErrorf("storage.topology must be one of: %s", strings.Join(names, ", "))
	}
	ashift := 12
	if v, present := m["ashift"]; present {
		n, ok := integerValue(v)
		if !ok || n < 9 || n > 16 {
			return Storage{}, setupErrorf("storage.ashift must be an integer from 9 through 16")
		}
		ashift = n
	}
	storage := Storage{Devices: devices, Topology: topology, Ashift: ashift}
	if storage.CreatePool, err = boolean(m["createPool"], "storage.createPool", false); err != nil {
		return Storage{}, err
	}
	if storage.WipeDevices, err = boolean(m["wipeDevices"], "storage.wipeDevices", false); err != nil {
		return Storage{}, err
	}
	if storage.CreatePool {
		if len(devices) < required {
			return Storage{}, setupErrorf("storage.topology=%s requires at least %d device(s)", topology, required)
		}
		if topology == "single" && len(devices) != 1 {
			return Storage{}, setupErrorf("storage.topology=single requires exactly one device; use stripe for multiple unmirrored devices")
		}
	} else if len(devices) > 0 || storage.WipeDevices {
		return Storage{}, setupErrorf("storage.devices/wipeDevices require storage.createPool=true")
	}
	return storage, nil
}

// NormalizeConfig validates a decoded setup document (an object as produced by
// nascommon.JSONLoads) and returns its canonical form. Unknown fields,
// plaintext passwords, unsafe device paths and unsupported modes are rejected.
func NormalizeConfig(raw map[string]any) (*Config, error) {
	if err := rejectUnknownFields(raw, []string{"schemaVersion", "storage", "accounts", "services", "deactivateMissingManagedAccounts", "runPreflight"}, "setup configuration"); err != nil {
		return nil, err
	}
	schema := field(raw, "schemaVersion", SchemaVersion)
	if !nascommon.EqualsInt(schema, SchemaVersion) {
		return nil, setupErrorf("Unsupported setup schemaVersion %s; expected %d", nascommon.Repr(schema), SchemaVersion)
	}

	rawAccounts, ok := field(raw, "accounts", []any{}).([]any)
	if !ok {
		return nil, setupErrorf("accounts must be a list")
	}
	accounts := make([]Account, 0, len(rawAccounts))
	usernames := make([]string, 0, len(rawAccounts))
	for i, item := range rawAccounts {
		account, err := NormalizeAccount(item, i)
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, account)
		usernames = append(usernames, account.Username)
	}
	if repeated := duplicates(usernames); len(repeated) > 0 {
		return nil, setupErrorf("Duplicate setup accounts: %s", strings.Join(repeated, ", "))
	}

	storage, err := normalizeStorage(field(raw, "storage", object{}))
	if err != nil {
		return nil, err
	}

	servicesRaw, ok := field(raw, "services", object{}).(object)
	if !ok {
		return nil, setupErrorf("services must be an object mapping V2 service IDs to lifecycle modes")
	}
	ids := make([]string, 0, len(servicesRaw))
	for id := range servicesRaw {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	services := make(map[string]string, len(ids))
	for _, id := range ids {
		name, err := nonEmptyString(id, "service id")
		if err != nil {
			return nil, err
		}
		mode, err := nonEmptyString(servicesRaw[id], "services."+name)
		if err != nil {
			return nil, err
		}
		if !contains(serviceModes, mode) {
			return nil, setupErrorf("services.%s must be one of: %s", name, strings.Join(serviceModes, ", "))
		}
		services[name] = mode
	}

	deactivate, err := boolean(raw["deactivateMissingManagedAccounts"], "deactivateMissingManagedAccounts", false)
	if err != nil {
		return nil, err
	}
	preflight, err := boolean(raw["runPreflight"], "runPreflight", true)
	if err != nil {
		return nil, err
	}
	return &Config{
		SchemaVersion:                    SchemaVersion,
		Storage:                          storage,
		Accounts:                         accounts,
		Services:                         services,
		DeactivateMissingManagedAccounts: deactivate,
		RunPreflight:                     preflight,
	}, nil
}

// ParseConfig decodes JSON text and normalizes it with NormalizeConfig.
func ParseConfig(text string) (*Config, error) {
	value, err := nascommon.JSONLoads(text)
	if err != nil {
		return nil, setupErrorf("Setup configuration is not valid JSON: %s", err)
	}
	m, ok := value.(object)
	if !ok {
		return nil, setupErrorf("setup configuration must be an object")
	}
	return NormalizeConfig(m)
}
