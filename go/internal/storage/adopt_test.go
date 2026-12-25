package storage

import (
	"reflect"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// scripted answers each command by its longest known beginning and records it.
func scripted(answers map[string]Result) (Backend, *[]string) {
	asked := &[]string{}
	return Open(storageplanrule.ZFS, func(argv ...string) (Result, error) {
		command := strings.Join(argv, " ")
		*asked = append(*asked, command)
		best := ""
		for start := range answers {
			if strings.HasPrefix(command, start) && len(start) > len(best) {
				best = start
			}
		}
		return answers[best], nil
	}), asked
}

const importListing = `   pool: tank
     id: 1234
  state: ONLINE
status: The pool was last accessed by another system.
 action: The pool can be imported using its name or numeric identifier and
	the '-f' flag.
   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-EY
 config:

	tank        ONLINE
	  sda       ONLINE

   pool: other
     id: 99
  state: UNAVAIL
status: The pool uses the following feature(s) not supported on this system:
	com.example:new (New: things)
 action: The pool cannot be imported.
 config:

	other       UNAVAIL  unsupported feature(s)
`

func TestImportablePools(t *testing.T) {
	backend, _ := answering(Result{Stdout: importListing}, nil)
	got, err := backend.Importable()
	want := []Importable{
		{Name: "tank", State: "ONLINE", Notice: "The pool was last accessed by another system.", UsedElsewhere: true},
		{Name: "other", State: "UNAVAIL", Notice: "The pool uses the following feature(s) not supported on this system: com.example:new (New: things)"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	backend, _ = answering(Result{Code: 1, Stderr: "no pools available to import"}, nil)
	if got, err := backend.Importable(); err != nil || len(got) != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	backend, _ = answering(Result{Code: 2, Stderr: "boom"}, nil)
	if _, err := backend.Importable(); err == nil {
		t.Error("a failed listing counted as no pools")
	}
}

const readOnlyImport = "zpool import -N -f -o readonly=on -o cachefile=none tank"

func TestInspectionWritesNothingAndExportsThePool(t *testing.T) {
	backend, asked := scripted(map[string]Result{
		"zpool get": {Stdout: "size\t100\nunsupported@org.example:idle\tinactive\nunsupported@org.example:used\treadonly\n"},
		"zfs list": {Stdout: "filesystem\t10\t/mnt/tank\toff\tnone\ttank\n" +
			"filesystem\t7\t/mnt/tank/my data\taes-256-gcm\tpassphrase\ttank/my data\nvolume\t3\t-\toff\tnone\ttank/disk\n"},
	})
	got, err := backend.InspectPool("tank")
	want := Inspection{
		Volumes: []Volume{
			{Name: "tank", Kind: "filesystem", Used: 10, MountPoint: "/mnt/tank"},
			{Name: "tank/my data", Kind: "filesystem", Used: 7, MountPoint: "/mnt/tank/my data", Key: "passphrase"},
			{Name: "tank/disk", Kind: "volume", Used: 3, MountPoint: "-"},
		},
		Blocking: []string{"org.example:used"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, %v", got, err)
	}
	if (*asked)[0] != readOnlyImport || (*asked)[len(*asked)-1] != "zpool export tank" {
		t.Errorf("asked %q", *asked)
	}

	backend, _ = scripted(map[string]Result{"zfs list": {Code: 1, Stderr: "boom"}, "zpool export": {Code: 1, Stderr: "busy"}})
	if _, err := backend.InspectPool("tank"); err == nil || !strings.Contains(err.Error(), "boom") || !strings.Contains(err.Error(), "read-only") {
		t.Errorf("error %v", err)
	}
	backend, asked = scripted(map[string]Result{"zpool import": {Code: 1, Stderr: "no such pool"}})
	if _, err := backend.InspectPool("tank"); err == nil || len(*asked) != 1 {
		t.Errorf("asked %q, %v", *asked, err)
	}
}

func TestAdoptionForcesOnlyWhenAskedAndNeverUpgrades(t *testing.T) {
	absent := Result{Code: 1, Stderr: "cannot open 'tank': no such pool"}
	for _, test := range []struct {
		name          string
		answers       map[string]Result
		usedElsewhere bool
		want          []string
	}{
		{"absent", map[string]Result{"zpool list": absent}, false, []string{"zpool list -H tank", "zpool import -N tank"}},
		{"used elsewhere", map[string]Result{"zpool list": absent}, true, []string{"zpool list -H tank", "zpool import -N -f tank"}},
		{"imported", map[string]Result{"zpool get": {Stdout: "off\n"}}, true,
			[]string{"zpool list -H tank", "zpool get -H -o value readonly tank"}},
		{"left by an inspection", map[string]Result{"zpool get": {Stdout: "on\n"}}, false,
			[]string{"zpool list -H tank", "zpool get -H -o value readonly tank", "zpool export tank", "zpool import -N tank"}},
	} {
		backend, asked := scripted(test.answers)
		if err := backend.AdoptPool("tank", test.usedElsewhere); err != nil || !reflect.DeepEqual(*asked, test.want) {
			t.Errorf("%s: asked %q, %v", test.name, *asked, err)
		}
	}
}
