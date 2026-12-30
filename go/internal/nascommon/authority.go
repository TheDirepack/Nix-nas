package nascommon

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/routerule"
)

// DefaultEffectivePath is where compiled V2 effective state lives unless
// NAS_V2_EFFECTIVE overrides it.
const DefaultEffectivePath = "/run/nas-control/effective.json"

// EffectivePath returns NAS_V2_EFFECTIVE, or DefaultEffectivePath when it is
// unset or empty.
func EffectivePath() string { return cmp.Or(os.Getenv("NAS_V2_EFFECTIVE"), DefaultEffectivePath) }

func asObject(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// capabilityValueError returns why a compiled capability value is unusable.
// A value that is not the canonical group is never a permission.
func capabilityValueError(serviceID, capabilityID string, value any) string {
	text, ok := value.(string)
	if !ok || text == "" {
		return "authorization capability " + Repr(serviceID) + "." + Repr(capabilityID) + " must be a non-empty string"
	}
	want, err := ApplicationCapabilityGroup(serviceID, capabilityID)
	if err != nil {
		return err.Error()
	}
	if text != want {
		return "authorization capability " + Repr(serviceID) + "." + Repr(capabilityID) + " must map to its canonical group, not " + Repr(value)
	}
	return ""
}

// LoadEffectiveAuthority strictly loads and validates V2 effective state,
// failing closed on malformed input. An empty path selects EffectivePath().
// Validation failures are *ValueError; read failures are the OS error.
func LoadEffectiveAuthority(path string) (map[string]any, error) {
	if path == "" {
		path = EffectivePath()
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- caller supplies the compiled authority path
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, valueErrorf("effective state %s is not valid UTF-8", path)
	}
	decoded, err := JSONLoads(string(raw))
	if err != nil {
		return nil, valueErrorf("effective state %s is not valid JSON: %v", path, err)
	}
	data, ok := asObject(decoded)
	if !ok {
		return nil, valueErrorf("effective state top-level must be object, got %s", TypeName(decoded))
	}
	version := data["schemaVersion"]
	if !EqualsInt(version, 2) && !EqualsInt(version, 3) {
		return nil, valueErrorf("effective state has unsupported schemaVersion %s", Repr(version))
	}
	derived, ok := asObject(data["derived"])
	if !ok {
		return nil, valueErrorf("effective state missing derived object")
	}
	authz, ok := asObject(derived["authorization"])
	if !ok {
		return nil, valueErrorf("effective state missing derived.authorization object")
	}
	services, ok := asObject(data["services"])
	if !ok {
		return nil, valueErrorf("effective state missing services object")
	}
	for _, id := range sortedKeys(services) {
		if declaration, ok := asObject(services[id]); !ok || len(declaration) == 0 {
			return nil, valueErrorf("services entry %s must be a non-empty object", Repr(id))
		}
	}
	for _, id := range sortedKeys(authz) {
		entry, ok := asObject(authz[id])
		if !ok {
			return nil, valueErrorf("authorization entry %s must be object", Repr(id))
		}
		if _, declared := services[id]; !declared {
			return nil, valueErrorf("authorization entry %s has no services declaration", Repr(id))
		}
		rawCaps, present := entry["capabilities"]
		if !present || rawCaps == nil {
			continue
		}
		caps, ok := asObject(rawCaps)
		if !ok {
			return nil, valueErrorf("authorization capabilities for %s must be object", Repr(id))
		}
		for _, capID := range sortedKeys(caps) {
			if problem := capabilityValueError(id, capID, caps[capID]); problem != "" {
				return nil, &ValueError{Msg: problem}
			}
		}
	}
	return data, nil
}

// ServiceCapability names a V2 service and one of its capabilities.
type ServiceCapability struct{ Service, Capability string }

// ResolveV2ServiceCapability resolves the service and capability named by the
// two environment variables (falling back to the given defaults) against the
// compiled effective state. A nil result with a nil error means "no grant".
// Authority that exists but is unavailable, unreadable or malformed is a
// *ValueError rather than an empty grant, because callers translate an empty
// desired set into deleting managed objects. An absent file means state has
// not been compiled yet and yields the fallback pair.
func ResolveV2ServiceCapability(serviceEnv, capabilityEnv, fallbackService, fallbackCapability string) (*ServiceCapability, error) {
	service := envOr(serviceEnv, fallbackService)
	capability := envOr(capabilityEnv, fallbackCapability)
	effective := EffectivePath()
	raw, err := os.ReadFile(effective) // #nosec G304 -- effective authority comes from appliance configuration
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, valueErrorf("effective state %s is unreadable: %v", effective, err)
		}
		// A dangling symlink, including the final component, means compiled
		// authority exists but is unreachable.
		for _, candidate := range pathAndParents(effective) {
			if info, lerr := os.Lstat(candidate); lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
				if _, serr := os.Stat(candidate); serr != nil {
					return nil, valueErrorf("effective state %s points through an unavailable symlink", effective)
				}
			}
		}
		return &ServiceCapability{service, capability}, nil
	}
	if !utf8.Valid(raw) {
		return nil, valueErrorf("effective state %s is not valid UTF-8", effective)
	}
	decoded, err := JSONLoads(string(raw))
	if err != nil {
		return nil, valueErrorf("effective state %s is not valid JSON: %v", effective, err)
	}
	data, ok := asObject(decoded)
	if !ok {
		return nil, valueErrorf("effective state %s top-level must be an object", effective)
	}
	container, _ := asObject(data["derived"])
	authorization, ok := asObject(container["authorization"])
	if !ok {
		return nil, valueErrorf("effective state %s is missing the derived.authorization object", effective)
	}
	// A parsed authority is authoritative: no synthetic grant exists once
	// compiled state does.
	services := map[string]any{}
	if rawServices, present := data["services"]; present {
		if services, ok = asObject(rawServices); !ok {
			return nil, valueErrorf("effective state %s services must be an object", effective)
		}
	}
	declaration, _ := asObject(services[service])
	declared, _ := asObject(declaration["authorization"])
	declaredCaps, ok := declared["capabilities"].([]any)
	if !ok {
		return nil, nil
	}
	found := false
	for _, item := range declaredCaps {
		entry, ok := asObject(item)
		id, isString := entry["id"].(string)
		if !ok || !isString || !routerule.ValidID(id) {
			return nil, nil
		}
		found = found || id == capability
	}
	if capability != DefaultCapability && !found {
		return nil, nil
	}
	entry, _ := asObject(authorization[service])
	caps, _ := asObject(entry["capabilities"])
	if value, present := caps[capability]; present && capabilityValueError(service, capability, value) == "" {
		return &ServiceCapability{service, capability}, nil
	}
	return nil, nil
}

func pathAndParents(path string) []string {
	out := []string{path}
	for {
		trimmed := strings.TrimRight(path, "/")
		i := strings.LastIndex(trimmed, "/")
		switch {
		case i < 0:
			return out
		case i == 0:
			return append(out, "/")
		}
		path = trimmed[:i]
		out = append(out, path)
	}
}
