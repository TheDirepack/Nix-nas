package setupconfig

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

var (
	reservationTokenRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	jobIDRE            = regexp.MustCompile(`^[0-9a-f]{24}$`)
	planDigestRE       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	adminUsernameRE    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// FirstStartRequest is the validated first-start systemd job request.
type FirstStartRequest struct {
	JobID                   string
	ReservationToken        string
	Config                  string
	PlanDigest              string
	Devices                 []string
	AllowDestructiveStorage bool
	ConfirmPasswordReapply  bool
	EncryptStorage          bool
}

var firstStartRequestKeys = []string{
	"schemaVersion", "jobId", "reservationToken", "config", "planDigest",
	"devices", "allowDestructiveStorage", "confirmPasswordReapply", "encryptStorage",
}

// ParseFirstStartRequest validates the exact request contract. A request with
// missing or extra fields, a bad identifier, relative config path, duplicate
// devices or non-boolean flags is rejected.
func ParseFirstStartRequest(text string) (*FirstStartRequest, error) {
	value, err := nascommon.JSONLoads(text)
	if err != nil {
		return nil, setupErrorf("First-start job request is invalid")
	}
	m, ok := value.(object)
	if !ok || len(m) != len(firstStartRequestKeys) {
		return nil, setupErrorf("First-start job request contract is invalid")
	}
	for _, key := range firstStartRequestKeys {
		if _, present := m[key]; !present {
			return nil, setupErrorf("First-start job request contract is invalid")
		}
	}
	if n, ok := integerValue(m["schemaVersion"]); !ok || n != 1 {
		return nil, setupErrorf("First-start job request contract is invalid")
	}
	request := &FirstStartRequest{}
	matches := func(key string, re *regexp.Regexp) (string, bool) {
		s, ok := m[key].(string)
		return s, ok && re.MatchString(s)
	}
	if request.ReservationToken, ok = matches("reservationToken", reservationTokenRE); !ok {
		return nil, setupErrorf("First-start reservation token is invalid")
	}
	if request.JobID, ok = matches("jobId", jobIDRE); !ok {
		return nil, setupErrorf("First-start job identifier is invalid")
	}
	if config, isString := m["config"].(string); isString && filepath.IsAbs(config) {
		request.Config = config
	} else {
		return nil, setupErrorf("First-start job configuration path is invalid")
	}
	if request.PlanDigest, ok = matches("planDigest", planDigestRE); !ok {
		return nil, setupErrorf("First-start job plan digest is invalid")
	}
	devices, ok := m["devices"].([]any)
	if !ok {
		return nil, setupErrorf("First-start job devices are invalid")
	}
	seen := map[string]struct{}{}
	for _, item := range devices {
		device, ok := item.(string)
		if _, repeated := seen[device]; !ok || device == "" || repeated {
			return nil, setupErrorf("First-start job devices are invalid")
		}
		seen[device] = struct{}{}
		request.Devices = append(request.Devices, device)
	}
	flags := []struct {
		key string
		dst *bool
	}{
		{"allowDestructiveStorage", &request.AllowDestructiveStorage},
		{"confirmPasswordReapply", &request.ConfirmPasswordReapply},
		{"encryptStorage", &request.EncryptStorage},
	}
	for _, flag := range flags {
		b, ok := m[flag.key].(bool)
		if !ok {
			return nil, setupErrorf("First-start job confirmation flags are invalid")
		}
		*flag.dst = b
	}
	return request, nil
}

// Administrator is the first-start administrator account. Password is a
// secret and never serializes.
type Administrator struct {
	Username string
	Name     string
	Email    string
	Password secret.Secret
}

// FirstStartSecrets is the validated first-start secret payload.
type FirstStartSecrets struct {
	KeePass       secret.StrongKeePassPassword
	Administrator Administrator
}

var administratorFields = []struct {
	key   string
	limit int
}{{"username", 64}, {"name", 256}, {"email", 320}, {"password", 4096}}

// validEmail is the first-start address shape: one non-space local part, "@",
// and a domain with an interior dot, none of it containing "@" or whitespace.
func validEmail(email string) bool {
	if strings.IndexFunc(email, nascommon.IsPySpace) >= 0 || strings.Count(email, "@") != 1 {
		return false
	}
	local, host, _ := strings.Cut(email, "@")
	if local == "" {
		return false
	}
	runes := []rune(host)
	for i := 1; i < len(runes)-1; i++ {
		if runes[i] == '.' {
			return true
		}
	}
	return false
}

func parseAdministrator(value any) (Administrator, error) {
	m, ok := value.(object)
	if !ok || len(m) != len(administratorFields) {
		return Administrator{}, setupErrorf("First-start administrator details are invalid")
	}
	fields := map[string]string{}
	for _, f := range administratorFields {
		if _, present := m[f.key]; !present {
			return Administrator{}, setupErrorf("First-start administrator details are invalid")
		}
	}
	for _, f := range administratorFields {
		s, ok := m[f.key].(string)
		bad := !ok || s == "" || utf8.RuneCountInString(s) > f.limit
		if !bad {
			for _, r := range s {
				if isControl(r) {
					bad = true
					break
				}
			}
		}
		if bad {
			return Administrator{}, setupErrorf("Administrator %s must be a bounded nonempty single-line value", f.key)
		}
		fields[f.key] = s
	}
	switch {
	case !adminUsernameRE.MatchString(fields["username"]):
		return Administrator{}, setupErrorf("Administrator username is invalid")
	case fields["username"] == "akadmin":
		return Administrator{}, setupErrorf("Administrator username is the reserved bootstrap identity")
	case !validEmail(fields["email"]):
		return Administrator{}, setupErrorf("Administrator email is invalid")
	case utf8.RuneCountInString(fields["password"]) < 12:
		return Administrator{}, setupErrorf("Administrator password must contain at least 12 characters")
	case strings.Contains(fields["password"], ":"):
		return Administrator{}, setupErrorf("Administrator password must not contain a colon")
	}
	return Administrator{
		Username: fields["username"],
		Name:     fields["name"],
		Email:    fields["email"],
		Password: secret.FromBytes([]byte(fields["password"])),
	}, nil
}

// ParseFirstStartSecrets validates the {"keepass", "administrator"} payload
// and the KeePass strength floor against the administrator password. The JSON
// text itself cannot be wiped by this function; callers should keep it as
// short-lived as possible and zero their buffer.
func ParseFirstStartSecrets(text []byte) (FirstStartSecrets, error) {
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(text, &payload); err != nil {
		return FirstStartSecrets{}, setupErrorf("First-start secret payload is invalid")
	}
	keepassRaw, hasKeepass := payload["keepass"]
	adminRaw, hasAdmin := payload["administrator"]
	if len(payload) != 2 || !hasKeepass || !hasAdmin {
		return FirstStartSecrets{}, setupErrorf("First-start secret payload contract is invalid")
	}
	var password string
	if err := json.Unmarshal(keepassRaw, &password); err != nil {
		return FirstStartSecrets{}, setupErrorf("First-start KeePass database password is invalid")
	}
	if strings.ContainsAny(password, "\n\r") {
		return FirstStartSecrets{}, setupErrorf("KeePassXC database password must be a single line")
	}
	keepass, err := NormalizeSecretLine([]byte(password), "KeePass database password")
	if err != nil {
		return FirstStartSecrets{}, err
	}
	adminValue, err := nascommon.JSONLoads(string(adminRaw))
	if err != nil {
		return FirstStartSecrets{}, setupErrorf("First-start administrator details are invalid")
	}
	administrator, err := parseAdministrator(adminValue)
	if err != nil {
		keepass.Destroy()
		return FirstStartSecrets{}, err
	}
	strong, err := ValidateKeePassPasswordStrength(keepass, &administrator.Password)
	if err != nil {
		keepass.Destroy()
		administrator.Password.Destroy()
		return FirstStartSecrets{}, err
	}
	return FirstStartSecrets{KeePass: strong, Administrator: administrator}, nil
}
