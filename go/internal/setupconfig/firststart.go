package setupconfig

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/TheDirepack/Nix-nas/go/internal/firststartrule"
	"github.com/TheDirepack/Nix-nas/go/internal/identityrule"
	"github.com/TheDirepack/Nix-nas/go/internal/inputrule"
	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
)

// FirstStartRequest is the validated first-start systemd job request.
type FirstStartRequest struct {
	JobID                   string
	Config                  string
	PlanDigest              string
	Devices                 []string
	AllowDestructiveStorage bool
	EncryptStorage          bool
}

var firstStartRequestKeys = []string{
	"schemaVersion", "jobId", "config", "planDigest",
	"devices", "allowDestructiveStorage", "encryptStorage",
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
	matches := func(key string, valid func(string) bool) (string, bool) {
		s, ok := m[key].(string)
		return s, ok && valid(s)
	}
	if request.JobID, ok = matches("jobId", firststartrule.ValidJobID); !ok {
		return nil, setupErrorf("First-start job identifier is invalid")
	}
	if config, isString := m["config"].(string); isString && filepath.IsAbs(config) {
		request.Config = config
	} else {
		return nil, setupErrorf("First-start job configuration path is invalid")
	}
	if request.PlanDigest, ok = matches("planDigest", setuprule.ValidDigest); !ok {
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
	// VariedPassword says that the password has enough different characters.
	VariedPassword bool
}

// CheckFreshPassword refuses passwords such as one character repeated. Only a
// fresh first start asks this: a resumed one must take the password that it
// began with.
func (a Administrator) CheckFreshPassword() error {
	if a.VariedPassword {
		return nil
	}
	return setupErrorf("Administrator password must contain at least %d different characters", administratorMinDistinct)
}

// FirstStartSecrets is the validated first-start secret payload.
type FirstStartSecrets struct {
	KeePass       secret.StrongKeePassPassword
	Administrator Administrator
}

const administratorMinDistinct = secret.KeePassMinDistinct

// The most characters of each field of the administrator.
const (
	usernameRunes = 64
	nameRunes     = 256
	emailRunes    = 320
	passwordRunes = secret.MaxLineRunes
)

// MaxFirstStartSecretBytes holds every secret payload whose fields are within
// their limits. In JSON a character takes at most 12 bytes, as two \u escapes;
// the rest is for the keys and punctuation.
const MaxFirstStartSecretBytes = 12*(secret.MaxLineRunes+usernameRunes+nameRunes+emailRunes+passwordRunes) + 1024

func distinctRunes(s string) int {
	seen := map[rune]struct{}{}
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}

var administratorFields = []struct {
	key   string
	limit int
}{{"username", usernameRunes}, {"name", nameRunes}, {"email", emailRunes}, {"password", passwordRunes}}

// validEmail also refuses the blanks outside ASCII.
func validEmail(email string) bool {
	return inputrule.Mail(email) && strings.IndexFunc(email, nascommon.IsPySpace) < 0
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
		if !ok || !inputrule.Line(s) || utf8.RuneCountInString(s) > f.limit {
			return Administrator{}, setupErrorf("Administrator %s must be a bounded nonempty single-line value", f.key)
		}
		fields[f.key] = s
	}
	switch {
	case identityrule.Reserved(fields["username"]):
		return Administrator{}, setupErrorf("Administrator username is the reserved bootstrap identity")
	case !firststartrule.AdministratorOK(fields["username"]):
		return Administrator{}, setupErrorf("Administrator username is invalid")
	case strings.TrimFunc(fields["name"], nascommon.IsPySpace) == "":
		return Administrator{}, setupErrorf("Administrator name must include a non-whitespace character")
	case !validEmail(fields["email"]):
		return Administrator{}, setupErrorf("Administrator email is invalid")
	case utf8.RuneCountInString(fields["password"]) < 12:
		return Administrator{}, setupErrorf("Administrator password must contain at least 12 characters")
	case !inputrule.BasicPassword(fields["password"]):
		return Administrator{}, setupErrorf("Administrator password must not contain a colon")
	}
	return Administrator{
		Username: fields["username"],
		Name:     fields["name"],
		Email:    fields["email"],
		Password: secret.FromBytes([]byte(fields["password"])),

		VariedPassword: distinctRunes(fields["password"]) >= administratorMinDistinct,
	}, nil
}

// ParseFirstStartSecrets validates the {"keepass", "administrator"} payload
// and the KeePass strength floor against the administrator password. The JSON
// text itself cannot be wiped by this function; callers should keep it as
// short-lived as possible and zero their buffer.
func ParseFirstStartSecrets(text []byte) (FirstStartSecrets, error) {
	// The submission and the detached worker refuse at the same size.
	if len(text) > MaxFirstStartSecretBytes {
		return FirstStartSecrets{}, setupErrorf("First-start secret payload exceeds its size limit")
	}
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
