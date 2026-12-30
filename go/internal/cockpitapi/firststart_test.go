package cockpitapi

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/outcome"
)

const keepassFixture = "keepass fixture passphrase"

func administrator() json.RawMessage {
	return json.RawMessage(`{"username":"nasadmin","name":"NAS Administrator","email":"admin@example.test","password":"admin-password"}`)
}

func newRequest(t *testing.T, password string, admin json.RawMessage, digestText string, devices []string, allow, encrypt bool) (FirstStartRequest, error) {
	t.Helper()
	return NewFirstStartRequest(password, admin, digestText, devices, allow, encrypt)
}

func preparedFirstStart() map[string]any {
	return map[string]any{
		"status": "ready", "planDigest": repeat("a", 64), "requiresDestructiveConfirmation": true,
		"storage": map[string]any{"devices": []any{"/dev/a", "/dev/b"}},
	}
}

func (e *testEnv) prepare(status map[string]any) {
	data, _ := json.Marshal(status)
	e.host.on([]string{"nas-setup", "prepare-first-start"}, ok(string(data)), nil)
}

func TestNewFirstStartRequestRejectsBadInputs(t *testing.T) {
	admin := func(key, value string) json.RawMessage {
		var fields map[string]string
		_ = json.Unmarshal(administrator(), &fields)
		fields[key] = value
		data, _ := json.Marshal(fields)
		return data
	}
	for _, test := range []struct {
		name     string
		password string
		admin    json.RawMessage
		digest   string
		devices  []string
		message  string
	}{
		{"multi-line password", "x\ny", administrator(), repeat("a", 64), nil, "single line"},
		{"carriage return", "x\ry", administrator(), repeat("a", 64), nil, "single line"},
		{"empty password", "", administrator(), repeat("a", 64), nil, "password is required"},
		{"overlong password", repeat("p", 4097), administrator(), repeat("a", 64), nil, "no longer than 4096"},
		{"NUL password", "a\x00b", administrator(), repeat("a", 64), nil, "no longer than 4096"},
		{"bad email", keepassFixture, admin("email", "not-an-email"), repeat("a", 64), nil, "email is invalid"},
		{"short admin password", keepassFixture, admin("password", "too-short"), repeat("a", 64), nil, "at least 12"},
		{"reserved username", keepassFixture, admin("username", "akadmin"), repeat("a", 64), nil, "reserved bootstrap"},
		{"missing administrator", keepassFixture, nil, repeat("a", 64), nil, "administrator details are invalid"},
		{"null administrator", keepassFixture, json.RawMessage("null"), repeat("a", 64), nil, "administrator details are invalid"},
		{"extra administrator field", keepassFixture, json.RawMessage(`{"username":"nasadmin","name":"n","email":"a@b.test","password":"admin-password","extra":1}`), repeat("a", 64), nil, "administrator details are invalid"},
		{"bad digest", keepassFixture, administrator(), "bad", nil, "plan digest"},
		{"uppercase digest", keepassFixture, administrator(), repeat("A", 64), nil, "plan digest"},
		{"duplicate devices", keepassFixture, administrator(), repeat("a", 64), []string{"/dev/a", "/dev/a"}, "duplicates"},
		{"empty device", keepassFixture, administrator(), repeat("a", 64), []string{""}, "bounded list"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewFirstStartRequest(test.password, test.admin, test.digest, test.devices, false, true)
			wantError(t, err, test.message)
			if strings.Contains(err.Error(), "admin-password") || strings.Contains(err.Error(), keepassFixture) {
				t.Fatalf("secret reflected: %v", err)
			}
		})
	}
}

func TestDecodeFirstStartBodyRequiresTheExactSubmission(t *testing.T) {
	full := map[string]any{
		"password": keepassFixture, "administrator": json.RawMessage(administrator()), "planDigest": repeat("a", 64),
		"devices": []string{"/dev/a"}, "allowDestructiveStorage": true, "encryptStorage": false,
	}
	body := func(mutate func(map[string]any)) []byte {
		copyOf := map[string]any{}
		for k, v := range full {
			copyOf[k] = v
		}
		mutate(copyOf)
		return []byte(mustJSON(t, copyOf))
	}
	request, err := DecodeFirstStartBody(body(func(map[string]any) {}))
	if err != nil || request.encrypt || !request.allow || len(request.devices.Strings()) != 1 {
		t.Fatalf("%+v %v", request, err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"missing password": func(m map[string]any) { delete(m, "password") },
		"missing devices":  func(m map[string]any) { delete(m, "devices") },
		"missing flag":     func(m map[string]any) { delete(m, "encryptStorage") },
		"missing admin":    func(m map[string]any) { delete(m, "administrator") },
		"unknown field":    func(m map[string]any) { m["extra"] = 1 },
		"password type":    func(m map[string]any) { m["password"] = 5 },
		"digest type":      func(m map[string]any) { m["planDigest"] = 5 },
		"devices type":     func(m map[string]any) { m["devices"] = "a" },
		"null devices":     func(m map[string]any) { m["devices"] = nil },
		"device item type": func(m map[string]any) { m["devices"] = []any{1} },
		"string flag":      func(m map[string]any) { m["allowDestructiveStorage"] = "yes" },
		"null flag":        func(m map[string]any) { m["encryptStorage"] = nil },
		"numeric flag":     func(m map[string]any) { m["encryptStorage"] = 1 },
	} {
		if _, err := DecodeFirstStartBody(body(mutate)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, text := range []string{"", "{", "[]", "null", `{} {}`} {
		if _, err := DecodeFirstStartBody([]byte(text)); err == nil {
			t.Errorf("%q accepted", text)
		}
	}
}

func TestStartFirstStartRejectsStatusDigestDeviceAndDestructiveMismatches(t *testing.T) {
	request, err := newRequest(t, keepassFixture, administrator(), repeat("a", 64), []string{"/dev/a", "/dev/b"}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	mutated := func(key string, value any) map[string]any {
		status := preparedFirstStart()
		status[key] = value
		return status
	}
	for _, test := range []struct {
		name    string
		status  map[string]any
		message string
	}{
		{"blocked", map[string]any{"status": "blocked", "message": "not ready"}, "not ready"},
		{"blocked error field", map[string]any{"status": "blocked", "error": "broken"}, "broken"},
		{"blocked bare", map[string]any{"status": "blocked"}, "First-start configuration is not ready"},
		{"stale", mutated("planDigest", repeat("b", 64)), "stale"},
		{"digest type", mutated("planDigest", 5), "device plan is invalid"},
		{"invalid device plan", mutated("storage", map[string]any{"devices": []any{5}}), "device plan is invalid"},
		{"device plan type", mutated("storage", map[string]any{"devices": "x"}), "device plan is invalid"},
		{"device mismatch", mutated("storage", map[string]any{"devices": []any{"/dev/a"}}), "do not match the reviewed plan"},
		{"destructive", preparedFirstStart(), "Confirm destructive"},
	} {
		t.Run(test.name, func(t *testing.T) {
			env := newTestEnv(t)
			env.prepare(test.status)
			env.app.OperationFree = func(string) error { t.Fatal("asked for the lock"); return nil }
			_, err := env.app.StartFirstStart(request)
			wantError(t, err, test.message)
		})
	}
	env := newTestEnv(t)
	env.prepare(map[string]any{"status": "complete"})
	result, err := env.app.StartFirstStart(request)
	if err != nil || result.complete == nil || result.complete.Status != "complete" {
		t.Fatalf("complete: %v %v", result, err)
	}
}

func submitFixture(t *testing.T) (*testEnv, FirstStartRequest) {
	env := newTestEnv(t)
	env.prepare(preparedFirstStart())
	env.host.on([]string{"systemd-run"}, ok(""), nil)
	request, err := newRequest(t, "db keepass passphrase", administrator(), repeat("a", 64), []string{"/dev/a", "/dev/b"}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	return env, request
}

func TestStartFirstStartSubmitsPrivateJob(t *testing.T) {
	env, request := submitFixture(t)
	result, err := env.app.StartFirstStart(request)
	if err != nil || result.submitted == nil {
		t.Fatalf("%v %v", result, err)
	}
	if active, found := env.app.readActiveSetupJob(); !found || active != *result.submitted {
		t.Fatalf("active job %v", active)
	}
	doc := decode(t, result)
	if doc["status"] != "submitted" || doc["schemaVersion"] != float64(1) {
		t.Fatalf("%v", doc)
	}
	jobID := result.submitted.String()
	requestPath := filepath.Join(env.app.Cfg.RequestRoot, jobID+".json")
	passwordPath := filepath.Join(env.app.Cfg.RequestRoot, jobID+".password")
	for _, path := range []string{requestPath, passwordPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", path, info, err)
		}
	}
	if info, _ := os.Stat(env.app.Cfg.RequestRoot); info.Mode().Perm() != 0o700 {
		t.Fatalf("request root mode %v", info.Mode())
	}
	jobText, _ := os.ReadFile(requestPath)
	var job map[string]any
	if err := json.Unmarshal(jobText, &job); err != nil {
		t.Fatal(err)
	}
	if job["encryptStorage"] != false || job["allowDestructiveStorage"] != true ||
		job["planDigest"] != repeat("a", 64) || job["jobId"] != jobID ||
		job["config"] != resolvePath(env.app.Cfg.FirstStartConfig) {
		t.Fatalf("job %v", job)
	}
	if strings.Contains(string(jobText), "db keepass passphrase") || strings.Contains(string(jobText), "admin-password") {
		t.Fatal("secrets staged in the request file")
	}
	passwordText, _ := os.ReadFile(passwordPath)
	var secrets struct {
		Keepass       string
		Administrator map[string]string
	}
	if err := json.Unmarshal(passwordText, &secrets); err != nil || secrets.Keepass != "db keepass passphrase" ||
		secrets.Administrator["password"] != "admin-password" || secrets.Administrator["username"] != "nasadmin" || len(secrets.Administrator) != 4 {
		t.Fatalf("password file %s: %v", passwordText, err)
	}
	for _, c := range env.host.calls {
		if strings.Contains(strings.Join(c.argv, " "), "passphrase") || strings.Contains(strings.Join(c.argv, " "), "admin-password") {
			t.Fatalf("secret in argv: %v", c.argv)
		}
	}
	for _, line := range env.host.logged() {
		if strings.Contains(line, "passphrase") || strings.Contains(line, "admin-password") {
			t.Fatalf("secret in log: %s", line)
		}
	}
}

func TestStartFirstStartCleansUpOnFailure(t *testing.T) {
	env, request := submitFixture(t)
	env.host.on([]string{"systemd-run"}, nascommon.CommandResult{ReturnCode: 1, Stderr: "launch failed"}, nil)
	_, err := env.app.StartFirstStart(request)
	wantError(t, err, "Operation failed")
	entries, _ := os.ReadDir(env.app.Cfg.RequestRoot)
	if len(entries) != 0 {
		t.Fatalf("staged secrets left behind: %v", entries)
	}
	if active, found := env.app.readActiveSetupJob(); found {
		t.Fatalf("job %v is recorded although no worker started", active)
	}
}

func TestStartFirstStartNeedsARecordedJob(t *testing.T) {
	env, request := submitFixture(t)
	env.app.writeReplaceFn = func(string, string) error { return errors.New("no space left on device") }
	_, err := env.app.StartFirstStart(request)
	wantError(t, err, "no space left")
	if len(env.host.callsFor("systemd-run")) != 0 {
		t.Fatal("an untracked worker was started")
	}
}

func TestStartFirstStartGoesOnWithARecordThatIsInPlace(t *testing.T) {
	env, request := submitFixture(t)
	env.app.writeReplaceFn = func(path, content string) error {
		if err := writePrivateReplace(path, content); err != nil {
			return err
		}
		return outcome.Committed(path, errors.New("directory sync failed"))
	}
	result, err := env.app.StartFirstStart(request)
	if err != nil {
		t.Fatal(err)
	}
	active, found := env.app.readActiveSetupJob()
	if !found || result.submitted == nil || active != *result.submitted {
		t.Fatalf("recorded %v (%v), submitted %v", active, found, result.submitted)
	}
	for _, suffix := range []string{".json", ".password"} {
		if _, err := os.Stat(filepath.Join(env.app.Cfg.RequestRoot, active.String()+suffix)); err != nil {
			t.Errorf("the worker misses its input: %v", err)
		}
	}
	if len(env.host.callsFor("systemd-run")) != 1 {
		t.Error("no worker started")
	}
	if token, err := env.app.IssueSetupCapability(active); err != nil || token.String() == "" {
		t.Errorf("capability: %v", err)
	}
}

func TestStartFirstStartRechecksRecoveryAfterTheLockProbe(t *testing.T) {
	for name, second := range map[string]map[string]any{
		"manual recovery": {"status": "manual-recovery-required", "message": "Setup stopped at storage"},
		"changed plan":    {"status": "ready", "planDigest": repeat("b", 64)},
	} {
		t.Run(name, func(t *testing.T) {
			env, request := submitFixture(t)
			first, secondText := mustJSON(t, preparedFirstStart()), mustJSON(t, second)
			queries := 0
			env.host.handlers = nil
			env.host.handlers = append(env.host.handlers, func(argv []string, _ nascommon.RunOptions) (nascommon.CommandResult, error, bool) {
				if argv[0] == "nas-setup" {
					queries++
					if queries == 1 {
						return ok(first), nil, true
					}
					return ok(secondText), nil, true
				}
				return nascommon.CommandResult{}, errors.New("unexpected " + argv[0]), true
			})
			_, err := env.app.StartFirstStart(request)
			if err == nil {
				t.Fatal("the changed plan was accepted")
			}
			if _, statErr := os.Stat(env.app.Cfg.RequestRoot); !os.IsNotExist(statErr) {
				t.Fatal("secrets staged after the plan changed")
			}
			if len(env.host.callsFor("systemd-run")) != 0 {
				t.Fatal("unit started")
			}
		})
	}
}

func TestStartFirstStartReportsABusyLock(t *testing.T) {
	env, request := submitFixture(t)
	env.app.OperationFree = func(string) error { return &oplock.OperationBusyError{Message: "lock held"} }
	_, err := env.app.StartFirstStart(request)
	wantError(t, err, "lock held")
	if len(env.host.callsFor("systemd-run")) != 0 {
		t.Fatal("unit started while the lock was held")
	}
}

func TestFirstStartUnitUsesHardenedTransientUnit(t *testing.T) {
	env := newTestEnv(t)
	env.app.Cfg.PublicHost = "nas.example.test"
	env.host.on([]string{"systemd-run"}, ok(""), nil)
	job := repeat("a", 24)
	devices, _ := NewDevices([]string{"/dev/disk/by-id/test-disk"})
	if err := env.app.startFirstStartUnit(jobID("a"), "/request", "/password", devices); err != nil {
		t.Fatal(err)
	}
	command := env.host.callsFor("systemd-run")[0].argv
	if strings.Join(command[:3], " ") != "systemd-run --unit nas-first-start-"+job+".service" {
		t.Fatalf("command %v", command[:3])
	}
	has := func(item string) bool { return containsString(command, item) }
	for _, want := range []string{
		"--property=ProtectSystem=strict", "--property=ProtectHome=read-only", "--property=RuntimeDirectory=nas-secret-runtime",
		"--property=RuntimeDirectoryMode=0700", "--property=RuntimeDirectoryPreserve=yes", "--property=DevicePolicy=closed",
		"--property=DeviceAllow=/dev/zfs rw", "--property=DeviceAllow=/dev/disk/by-id/test-disk rw",
		"--property=ReadWritePaths=-/tank", "--property=NoNewPrivileges=yes",
		"--property=PrivateTmp=yes", "--property=Environment=NAS_PUBLIC_HOST=nas.example.test",
		"--property=Environment=NAS_AUTHENTIK_BOOTSTRAP_TOKEN_FILE=/run/nas-secrets/authentik/bootstrap-token",
		"--password-file", "--request-file", "--collect",
	} {
		if !has(want) {
			t.Fatalf("missing %q in %v", want, command)
		}
	}
	if has("--property=PrivateDevices=yes") {
		t.Fatal("PrivateDevices conflicts with provisioning access")
	}
	var writable []string
	for _, item := range command {
		if strings.HasPrefix(item, "--property=ReadWritePaths=") && !strings.HasPrefix(item, "--property=ReadWritePaths=-") {
			writable = strings.Fields(strings.TrimPrefix(item, "--property=ReadWritePaths="))
		}
	}
	for _, want := range []string{"/run/nas-secret-runtime", "/var/lib/nas-first-start", "/var/lib/nas-control-plane", "/etc"} {
		if !containsString(writable, want) {
			t.Fatalf("%s not writable: %v", want, writable)
		}
	}
	for _, forbidden := range []string{"/run", "/run/nas-secrets", "/home"} {
		if containsString(writable, forbidden) {
			t.Fatalf("%s must not be writable", forbidden)
		}
	}
	separator := indexOf(command, "--")
	if command[separator+1] != "nas-setup" || command[separator+2] != "run-first-start-job" {
		t.Fatalf("setup entry %v", command[separator:])
	}
	env.host.on([]string{"systemd-run"}, nascommon.CommandResult{ReturnCode: 1, Stderr: "failed"}, nil)
	other, _ := NewDevices([]string{"/dev/test"})
	if err := env.app.startFirstStartUnit(jobID("b"), "/r", "/p", other); err == nil {
		t.Fatal("launch failure ignored")
	}
}

func indexOf(list []string, value string) int {
	for i, item := range list {
		if item == value {
			return i
		}
	}
	return -1
}

func TestWritePrivateNewIsExclusiveAndPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := writePrivateNew(path, []byte("value")); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if data, _ := os.ReadFile(path); string(data) != "value" || info.Mode().Perm() != 0o600 {
		t.Fatalf("%q %v", data, info.Mode())
	}
	if err := writePrivateNew(path, []byte("again")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite allowed: %v", err)
	}
	if data, _ := os.ReadFile(path); string(data) != "value" {
		t.Fatal("existing secret replaced")
	}
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateNew(link, []byte("x")); err == nil {
		t.Fatal("symlink followed")
	}
}

func TestResolvePathHandlesMissingTails(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(resolvePath(real), "missing", "file.json")
	if got := resolvePath(filepath.Join(link, "missing", "file.json")); got != want {
		t.Fatalf("%s != %s", got, want)
	}
}
