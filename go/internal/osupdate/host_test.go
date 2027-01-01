package osupdate

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
)

// layout is what a run of the updater must know about a test host. The helper
// process receives it through the environment.
type layout struct {
	Root, Ready, Management string
	Signers                 string
	Probe                   string
	Answer                  time.Duration
}

const helperVariable = "OSUPDATE_TEST_LAYOUT"

// TestMain runs the updater itself when a test needs a process of its own.
func TestMain(m *testing.M) {
	if raw := os.Getenv(helperVariable); raw != "" {
		var place layout
		if err := json.Unmarshal([]byte(raw), &place); err != nil {
			panic(err)
		}
		os.Exit(run(os.Args[1:], os.LookupEnv, os.Stdin, os.Stdout, os.Stderr, 0, place.adjust))
	}
	os.Exit(m.Run())
}

func (l layout) adjust(cfg *config) {
	at := func(name string) string { return filepath.Join(l.Root, name) }
	cfg.Paths = Paths{Journal: at("state/journal.json"), CurrentSystem: at("current"), SystemProfile: at("profiles/system")}
	cfg.directory = at("checkout")
	cfg.machine = at("machine")
	cfg.stateRoot = at("state")
	cfg.cacheDir = at("cache")
	cfg.desiredState = []string{at("services")}
	cfg.settings = []string{at("services"), at("absent")}
	cfg.allowedSigners = l.Signers
	cfg.probe = l.Probe
	cfg.authentikReady = l.Ready
	cfg.caddyCA = at("ca.crt")
	cfg.lanHost = "example.com"
	cfg.management = l.Management
	cfg.firewallZone = "nas-lan"
	cfg.trustedInterfaces = []string{"lan0"}
	cfg.v2State = at("v2.json")
	cfg.v2Pending = at("pending")
	cfg.copypartySocket = at("copyparty.sock")
	cfg.cockpitSocket = at("cockpit.sock")
	cfg.settle = 2 * time.Second
	cfg.poll = 10 * time.Millisecond
	cfg.runtime = at("run")
	cfg.answer = l.Answer
}

// host is a small model of a NAS: two systems, the links that name the running
// and the persistent one, and stand-ins for the tools that move them.
type host struct {
	t *testing.T
	layout
	old, new string
}

// tools are the stand-ins. Each one first logs its call and reads the hook that
// a test may have placed.
var tools = map[string]string{
	"nix": `rev=${5##*rev=}; rev=${rev%%&*}
printf '{"revision":"%s"}' "$(cat "$R/evaluated" 2>/dev/null || printf %s "$rev")"`,
	"nixos-rebuild": `case $1 in
build) ln -s "$R/store/new" result ;;
test) ln -sfn "$3" "$R/current" ;;
switch)
  ln -sfn "$3" "$R/profiles/system-8-link"
  ln -sfn system-8-link "$R/profiles/system"
  ln -sfn "$3" "$R/current" ;;
esac`,
	"runuser": `shift 3
case "$1 $*" in
psql*migrations*) cat "$R/migrations" ;;
pg_dump*) echo tables ;;
pg_restore*) cat > "$R/restored" ;;
psql*RENAME*) echo first > "$R/migrations" ;;
esac`,
	"psql": `:`, "pg_dump": `:`,
	"nix-env": `ln -sfn "system-$4-link" "$2"`,
	"systemctl": `[ "$1" = is-active ] || exit 0
state=$(cat "$R/units/$3" 2>/dev/null || echo inactive)
echo "$state"; [ "$state" = active ]`,
	"zpool":        `cat "$R/pools"`,
	"zfs":          `:`,
	"ip":           `cat "$R/$2-$1" 2>/dev/null || echo present`,
	"ss":           `cat "$R/sockets"`,
	"firewall-cmd": `cat "$R/zone"`,
	"probe":        `:`,
	// The real program, behind this directory.
	"tar": `PATH=${PATH#*:} exec tar "$@"`,
}

func newHost(t *testing.T) *host {
	t.Helper()
	// The name of a test makes the path of t.TempDir too long for a socket.
	root, err := os.MkdirTemp("", "nas")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	h := &host{t: t, layout: layout{Root: root}, old: filepath.Join(root, "store/old"), new: filepath.Join(root, "store/new")}
	for name, body := range tools {
		h.tool("bin/"+name, body)
	}
	for _, name := range []string{"old", "new"} {
		h.tool("store/"+name+"/bin/switch-to-configuration", `ln -sfn "$R/store/`+name+`" "$R/current"`)
		h.tool("store/"+name+"/sw/bin/nas-v2", `:`)
	}
	h.link("store/old", "current")
	h.link("../store/old", "profiles/system-7-link")
	h.link("system-7-link", "profiles/system")
	h.write("pools", "tank\tONLINE\t40%\n")
	h.write("zone", "nas-lan\n")
	h.write("migrations", "first\n")
	h.write("sockets", "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 *:443 *:*\n")
	h.write("v2.json", `{"schemaVersion":1,"startUnits":["app.service","app-ready.service","copyparty.service"],"readinessUnits":["app-ready.service"]}`)
	h.write("services/app.yaml", "")
	for _, unit := range append([]string{protectedTarget, "sshd.service", "app.service", "copyparty.service"}, essentialUnits...) {
		h.write("units/"+unit, "active\n")
	}
	h.Probe = `["` + filepath.Join(root, "bin/probe") + `","an argument"]`

	h.git("init", "-q", "-b", "main")
	h.commit("one")

	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	ready := httptest.NewServer(ok)
	t.Cleanup(ready.Close)
	h.Ready = ready.URL
	route := httptest.NewTLSServer(ok)
	t.Cleanup(route.Close)
	h.Management = route.Listener.Addr().String()
	h.write("ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: route.Certificate().Raw})))
	// CopyParty serves everything below this address.
	h.listen("copyparty.sock", http.StripPrefix("/shares/", ok))
	h.listen("cockpit.sock", ok)

	// The lock belongs to this test, not to the machine.
	locks, previous := filepath.Join(root, "locks"), oplock.OperationRoot
	oplock.OperationRoot = locks
	t.Cleanup(func() { oplock.OperationRoot = previous })
	t.Setenv("NAS_OPERATION_ROOT", locks)
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	t.Setenv(oplock.CoordinationTokenEnv, "")
	t.Setenv("PATH", filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
	return h
}

func (h *host) at(name string) string { return filepath.Join(h.Root, name) }

func (h *host) write(name, content string) {
	h.t.Helper()
	path := h.at(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) tool(path, body string) {
	h.t.Helper()
	name := filepath.Base(path)
	h.write(path, "#!/bin/sh\nR='"+h.Root+"'\nnew() { [ \"$(readlink \"$R/current\")\" = \"$R/store/new\" ]; }\n"+
		"echo \""+name+" $*\" >> \"$R/log\"\n[ ! -e \"$R/hook/"+name+"\" ] || . \"$R/hook/"+name+"\"\n"+body+"\n")
	if err := os.Chmod(h.at(path), 0o700); err != nil { // #nosec G302 -- a program of the test
		h.t.Fatal(err)
	}
}

// hook runs shell code in a stand-in before its usual work. new succeeds while
// the candidate runs.
func (h *host) hook(tool, code string) { h.t.Helper(); h.write("hook/"+tool, code) }

func (h *host) link(target, name string) {
	h.t.Helper()
	path := h.at(name)
	if filepath.Dir(target) == "store" {
		target = h.at(target)
	}
	_ = os.Remove(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		h.t.Fatal(err)
	}
}

func (h *host) listen(name string, handler http.Handler) {
	h.t.Helper()
	listener, err := net.Listen("unix", h.at(name))
	if err != nil {
		h.t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	go func() { _ = server.Serve(listener) }()
	h.t.Cleanup(func() { _ = server.Close() })
}

func (h *host) git(args ...string) string {
	h.t.Helper()
	return gitIn(h.t, h.at("checkout"), args...)
}

func gitIn(t *testing.T, directory string, args ...string) string {
	t.Helper()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", append([]string{"-C", directory, "-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "protocol.file.allow=always"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (h *host) commit(content string) string {
	h.t.Helper()
	h.write("checkout/flake.nix", content)
	h.git("add", ".")
	h.git("commit", "-q", "-m", content)
	return h.git("rev-parse", "HEAD")
}

// result is the end of one run.
type result struct {
	code        int
	out, errout string
}

func (h *host) update(args ...string) result {
	h.t.Helper()
	return h.updateWith("", args...)
}

func (h *host) updateWith(input string, args ...string) result {
	h.t.Helper()
	// A rollback ignores these signals in the whole process.
	h.t.Cleanup(resetSignals)
	var stdout, stderr bytes.Buffer
	code := run(args, os.LookupEnv, strings.NewReader(input), &stdout, &stderr, 0, h.adjust)
	return result{code, stdout.String(), stderr.String()}
}

func (h *host) apply(more ...string) result {
	h.t.Helper()
	return h.update(append([]string{"--apply", "--non-interactive"}, more...)...)
}

// helper prepares a run in a process of its own.
func (h *host) helper(args ...string) *exec.Cmd {
	h.t.Helper()
	raw, err := json.Marshal(h.layout)
	if err != nil {
		h.t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), helperVariable+"="+string(raw))
	return cmd
}

// killed runs an update that a hook kills, as a power loss would.
func (h *host) killed(args ...string) {
	h.t.Helper()
	cmd := h.helper(append([]string{"--apply", "--non-interactive"}, args...)...)
	out, err := cmd.CombinedOutput()
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); err == nil || !ok || status.Signal() != syscall.SIGKILL {
		h.t.Fatalf("the update was not killed: %v\n%s", err, out)
	}
	if err := os.RemoveAll(h.at("hook")); err != nil {
		h.t.Fatal(err)
	}
	h.forget()
}

func (h *host) log() string {
	raw, _ := os.ReadFile(h.at("log"))
	return string(raw)
}

func (h *host) forget() { _ = os.Remove(h.at("log")) }

func (h *host) journal() map[string]any {
	h.t.Helper()
	raw, err := os.ReadFile(h.at("state/journal.json"))
	if err != nil {
		h.t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		h.t.Fatal(err)
	}
	return document
}

// runs requires the running and the persistent system.
func (h *host) runs(running, persistent string) {
	h.t.Helper()
	if got := resolve(h.at("current")); got != running {
		h.t.Errorf("%s runs instead of %s", got, running)
	}
	if got := resolve(h.at("profiles/system")); got != persistent {
		h.t.Errorf("%s is persistent instead of %s", got, persistent)
	}
}

// ended requires an exit status, a journal state and words of the message.
func (h *host) ended(got result, code int, state string, words ...string) {
	h.t.Helper()
	if got.code != code {
		h.t.Errorf("exit status %d instead of %d", got.code, code)
	}
	if state != "" && h.journal()["status"] != state {
		h.t.Errorf("journal is %v instead of %s", h.journal()["status"], state)
	}
	for _, word := range words {
		if !strings.Contains(got.out+got.errout, word) {
			h.t.Errorf("the output misses %q", word)
		}
	}
	if h.t.Failed() {
		h.t.Fatalf("output:\n%s%s\nlog:\n%s", got.out, got.errout, h.log())
	}
}

func (h *host) status() statusDocument {
	h.t.Helper()
	got := h.update("--status", "--json")
	var document statusDocument
	if err := json.Unmarshal([]byte(got.out), &document); err != nil || got.code != 0 {
		h.t.Fatalf("status %d: %v\n%s%s", got.code, err, got.out, got.errout)
	}
	return document
}

func (h *host) blockers() string {
	h.t.Helper()
	codes := []string{}
	for _, blocker := range h.status().ApplyBlockers {
		codes = append(codes, blocker.Code)
	}
	return strings.Join(codes, " ")
}
