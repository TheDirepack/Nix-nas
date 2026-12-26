package audit

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplockrule"
)

const adaID = "0123456789abcdef0123456789abcdef"

// fixture is a log of its own, for a process of the given unit without login.
func fixture(t *testing.T, unit string) (log string) {
	t.Helper()
	root := t.TempDir()
	log = filepath.Join(root, "log")
	mustWrite(t, filepath.Join(root, "login"), "4294967295")
	mustWrite(t, filepath.Join(root, "cgroup"), "0::/system.slice/"+unit+"\n")
	mustWrite(t, filepath.Join(root, "users", adaID), "ada")
	if err := os.Mkdir(log, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NAS_AUDIT_ROOT", log)
	t.Setenv("NAS_STATE_ALLOW_UNPRIVILEGED", "1")
	t.Setenv(recordedEnv, "")
	t.Setenv(SignInEnv, "")
	oldLogin, oldCgroup, oldSignIns, oldNow := loginUIDPath, cgroupPath, signIns, now
	loginUIDPath, cgroupPath, signIns = filepath.Join(root, "login"), filepath.Join(root, "cgroup"), filepath.Join(root, "users")
	clock := time.Date(2026, 11, 30, 23, 59, 57, 0, time.UTC)
	now = func() time.Time { clock = clock.Add(time.Second); return clock }
	t.Cleanup(func() { loginUIDPath, cgroupPath, signIns, now = oldLogin, oldCgroup, oldSignIns, oldNow })
	return log
}

func mustWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func events(t *testing.T, limit int) []Event {
	t.Helper()
	history, err := Read(limit)
	if err != nil || history.Damaged != 0 {
		t.Fatalf("%+v %v", history, err)
	}
	return history.Events
}

func TestARequestNamesItsAdministrator(t *testing.T) {
	fixture(t, cockpitUnit)
	mustWrite(t, filepath.Join(signIns, strings.Repeat("b", 32)), "bob")
	t.Setenv(SignInEnv, adaID)
	entry := Request("services-set", "demo off")
	// The command behind the request is the same change.
	if Operation("managed-services", "set demo off", false, true) != nil {
		t.Fatal("the change was recorded twice")
	}
	entry.End(Done)

	t.Setenv(recordedEnv, "")
	t.Setenv(SignInEnv, "../"+adaID)
	Operation("zfs-rollback", "", false, false)
	got := events(t, 10)
	if len(got) != 2 || !reflect.DeepEqual(got[1].Actor, Actor{Users: []string{"ada"}, Via: ViaCockpit}) ||
		got[1].Target != "demo off" || got[1].Outcome != Done {
		t.Fatalf("%+v", got)
	}
	// The terminal belongs to one of them.
	if !reflect.DeepEqual(got[0].Users, []string{"ada", "bob"}) || got[0].Outcome != "" {
		t.Fatalf("%+v", got[0])
	}
}

func TestTheWorkOfAUnitCountsOnlyWhenItMatters(t *testing.T) {
	fixture(t, "nas-update-apply.service")
	if Operation("syncthing-sync", "", false, false) != nil || Operation("state-export", "", true, true) != nil {
		t.Fatal("routine work was recorded")
	}
	Operation("nas-update", "--apply", false, true).End(Of(errors.New("x")))
	Note("applications-revision", strings.Repeat("ä", maxTarget))
	got := events(t, 10)
	if len(got) != 2 || got[1].Via != "nas-update-apply.service" || got[1].Users != nil || got[1].Outcome != Failed || got[0].Outcome != Done {
		t.Fatalf("%+v", got)
	}
}

func TestALoginCountsAcrossSudo(t *testing.T) {
	fixture(t, cockpitUnit)
	mustWrite(t, loginUIDPath, "4000000000\n")
	actor, origin := caller()
	if origin != oplockrule.OriginAccount || !reflect.DeepEqual(actor, Actor{Users: []string{"4000000000"}, Via: ViaAccount}) {
		t.Fatalf("%+v %v", actor, origin)
	}
}

func TestAnEndInTheNextMonthBelongsToItsStart(t *testing.T) {
	log := fixture(t, "x.service")
	entry := Begin(Actor{Via: "x"}, "first", "")
	for range 3 {
		Record(Actor{Via: "x"}, "later", "", Done)
	}
	entry.End(Unknown)
	if files, _ := os.ReadDir(log); len(files) != 2 {
		t.Fatalf("%v", files)
	}
	if got := events(t, 2); len(got) != 2 || got[0].Action != "later" {
		t.Fatalf("%+v", got)
	}
	if got := events(t, 10); len(got) != 4 || got[3].Outcome != Unknown {
		t.Fatalf("%+v", got)
	}
	mustWrite(t, filepath.Join(log, "2027-01.jsonl"), "{\n\n")
	if history, err := Read(10); err != nil || history.Damaged != 1 || len(history.Events) != 4 {
		t.Fatalf("%+v %v", history, err)
	}
	mustWrite(t, filepath.Join(log, "notes.txt"), "")
	if _, err := Read(10); err == nil {
		t.Fatal("a foreign file was ignored")
	}
}

func TestAMissingLogDoesNotStopAChange(t *testing.T) {
	log := fixture(t, "x.service")
	if err := os.RemoveAll(log); err != nil {
		t.Fatal(err)
	}
	Begin(Actor{}, "unlock", "").End(Done)
	if got := events(t, 10); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	var none *Entry
	none.End(Done)
	t.Setenv("NAS_AUDIT_ROOT", "")
	if os.Geteuid() != 0 && root() != "" {
		t.Fatal("an unprivileged command writes the log of the NAS")
	}
}
