package agents

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/agentrule"
)

const settings = `{"schemaVersion":1,"agents":{"helper":{"title":"Helper","enabled":true,"redirects":["http://localhost/callback"],` +
	`"mode":"apply","tools":["applications_mode"],"applications":["photos"],"users":["*"],"approval":[],` +
	`"changesPerHour":5,"callsPerMinute":60,"from":22,"to":6,"tokenMinutes":15}}}`

func TestSettingsAreStoredOnlyFromTheVersionThatWasRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents", "agents.json")
	empty, none, err := Read(path)
	if err != nil || len(empty.Agents) != 0 {
		t.Fatalf("%v %v", empty, err)
	}
	first, err := Write(path, none, []byte(settings))
	if err != nil {
		t.Fatal(err)
	}
	policy, revision, err := Read(path)
	if err != nil || revision != first {
		t.Fatalf("%q %q %v", revision, first, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	helper := policy.Agents["helper"]
	if helper.ModeOf() != agentrule.ModeApply || !helper.MayTouch("photos") || helper.MayTouch("mail") || !helper.MayManage("ada") {
		t.Fatalf("%+v", helper)
	}
	if !helper.Hour(time.Date(2026, 1, 1, 23, 0, 0, 0, time.UTC)) || helper.Hour(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("the working time goes over midnight")
	}
	if _, err := Write(path, none, []byte(settings)); !errors.Is(err, ErrStale) {
		t.Fatalf("a second writer got %v", err)
	}
}

func TestUnsafeSettingsAreRefused(t *testing.T) {
	for name, change := range map[string][2]string{
		"unknown field":         {`"title"`, `"root":true,"title"`},
		"another version":       {`"schemaVersion":1`, `"schemaVersion":2`},
		"name of an agent":      {`"helper"`, `"../helper"`},
		"redirect in the clear": {`http://localhost/callback`, `http://nas.example/callback`},
		"redirect with a user":  {`http://localhost/callback`, `https://a@b.example/`},
		"no redirect":           {`["http://localhost/callback"]`, `[]`},
		"mode":                  {`"apply"`, `"root"`},
		"reserved account":      {`"users":["*"]`, `"users":["akadmin"]`},
		"application":           {`"photos"`, `"Photos"`},
		"title of two lines":    {`"Helper"`, `"Help\ner"`},
		"no limit of calls":     {`"callsPerMinute":60`, `"callsPerMinute":0`},
		"hour":                  {`"from":22`, `"from":24`},
		"long token":            {`"tokenMinutes":15`, `"tokenMinutes":600`},
		"missing list":          {`"approval":[],`, ``},
		"second value":          {`}}}`, `}}}{}`},
	} {
		if text := strings.Replace(settings, change[0], change[1], 1); text == settings {
			t.Fatalf("%s: the case changes nothing", name)
		} else if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAnApprovalBelongsToOneCallAndOneUse(t *testing.T) {
	directory, now := filepath.Join(t.TempDir(), "waiting"), time.Unix(1_800_000_000, 0)
	call := func(tool, application string) Waiting {
		result, err := NewCall("helper", "ada", tool, application, map[string]any{"application": application}, []string{"why"})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	photos := call("applications_remove", "photos")
	id, asked, err := Ask(directory, photos, now)
	if err != nil || !asked {
		t.Fatal(id, asked, err)
	}
	if again, asked, err := Ask(directory, photos, now); err != nil || asked || again != id {
		t.Fatal(again, asked, err)
	}
	spend := func(call Waiting, at time.Time) bool {
		ok, err := Spend(directory, call, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if spend(photos, now) {
		t.Fatal("an open question is no approval")
	}
	if _, err := Decide(directory, id, true, now); err != nil {
		t.Fatal(err)
	}
	if _, err := Decide(directory, id, false, now); err == nil {
		t.Fatal("a call has one answer")
	}
	if spend(call("applications_remove", "mail"), now) || spend(call("applications_mode", "photos"), now) {
		t.Fatal("the approval ran another call")
	}
	if !spend(photos, now) || spend(photos, now) {
		t.Fatal("the approval must work exactly once")
	}

	late, _, err := Ask(directory, photos, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decide(directory, late, true, now); err != nil {
		t.Fatal(err)
	}
	if spend(photos, now.Add(waitingTime)) {
		t.Fatal("an old approval still works")
	}

	denied, _, err := Ask(directory, photos, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decide(directory, denied, false, now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Ask(directory, photos, now); !errors.Is(err, ErrDenied) || spend(photos, now) {
		t.Fatalf("a refused call got %v", err)
	}
	if _, err := Decide(directory, strings.Repeat("0", 32), true, now); err == nil {
		t.Fatal("an unknown call got an answer")
	}
}

func TestOneAgentCannotFillTheList(t *testing.T) {
	directory, now := t.TempDir(), time.Unix(1_800_000_000, 0)
	for i := range maxWaiting + 1 {
		call, err := NewCall("helper", "ada", "applications_remove", "", i, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Ask(directory, call, now); (err != nil) != (i == maxWaiting) {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	other, _ := NewCall("other", "ada", "applications_remove", "", 1, nil)
	if _, asked, err := Ask(directory, other, now); err != nil || !asked {
		t.Fatal(asked, err)
	}
	if err := os.WriteFile(filepath.Join(directory, strings.Repeat("a", 32)+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := List(directory, now); err == nil {
		t.Fatal("a damaged call was not reported")
	}
}
