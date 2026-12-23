package nassetup

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

// A reboot drops the runtime secrets, leaves the pool unimported and renumbers
// the disks. The interrupted run must import its pool, repeat what the reboot
// undid and finish without asking for the disks again.
func TestRunInterruptedByARebootImportsItsPoolAndFinishes(t *testing.T) {
	f := newFirstRunFixture(t)
	mustOK(t, os.MkdirAll(f.s.Cfg.SysBlockRoot, 0o755))
	reviewedDisk(t, f.s, f.root, "/dev/vdb", 8, 16, "41", "2048")
	mustOK(t, os.WriteFile(f.args.Config, []byte(strings.Replace(testConfig, `{"createPool":false}`,
		`{"createPool":true,"devices":["/dev/vdb"],"topology":"single","wipeDevices":true}`, 1)), 0o600))
	poolPresent, mounted, activated := false, false, false
	stop := true
	base := f.runner.handler
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		line := strings.Join(argv, " ")
		switch {
		case hasPrefix(argv, []string{"zpool", "list"}), hasPrefix(argv, []string{"zfs", "list"}):
			if !poolPresent {
				return Completed{ReturnCode: 1}, nil
			}
			return Completed{}, nil
		case hasInfix(argv, "lsblk"):
			return ok(`{"blockdevices":[{"path":"/dev/vdb","maj:min":"8:16","type":"disk","mountpoints":[null],"ro":false}]}`), nil
		case strings.HasSuffix(line, "-- cat /proc/swaps"):
			return ok("Filename Type Size Used Priority\n"), nil
		case strings.HasSuffix(line, "-- zpool import -N tank"):
			poolPresent = true
		case strings.HasSuffix(line, "-- nas-setup-storage"):
			created := !poolPresent
			if created != strings.HasPrefix(input, "unencrypted\ncreate\n") {
				t.Fatalf("pool present=%v but the worker received %q", poolPresent, input)
			}
			poolPresent, mounted = true, true
			if created {
				return ok(`{"createdPool":true,"createdDataset":true}`), nil
			}
			return ok(`{"createdPool":false,"createdDataset":false}`), nil
		case strings.HasSuffix(line, "nas-zfs-mount-check") && !mounted:
			return Completed{ReturnCode: 1}, nil
		case strings.Contains(line, "activate-setup-stdin"):
			activated = true
		case hasInfix(argv, "/run/nas-secrets/ready") && !activated:
			return Completed{ReturnCode: 1}, nil
		case strings.Contains(line, "apply-accounts") && stop:
			return exit(1, "power lost"), nil
		}
		return base(argv, opts, input)
	}
	status, err := f.s.firstStartStatus(f.args.Config)
	mustOK(t, err)
	if !*status.RequiresDestructiveConfirmation || len(status.Storage.DeviceIdentities) != 1 {
		t.Fatalf("a new pool must be reviewed: %+v", status.Storage)
	}
	f.args.ConfirmPlanDigest, err = NewPlanDigest(status.PlanDigest)
	mustOK(t, err)
	f.args.ConfirmStorageDevice, f.args.AllowDestructiveStorage = []string{"/dev/vdb"}, true
	_, err = f.s.FirstRun(f.args)
	mustErr(t, err, "power lost")
	// The runtime gets the regenerated authority, and nothing is activated
	// before the new database holds its secrets.
	order := ""
	for _, line := range f.runner.lines() {
		for name, part := range map[string]string{"adopt ": "adopt-authentik-bootstrap-stdin", "init ": "nas-secrets init", "setup ": "activate-setup-stdin", "activate ": "nas-secrets activate-stdin"} {
			if strings.Contains(line, part) {
				order += name
			}
		}
	}
	if order != "adopt init setup adopt activate " {
		t.Fatalf("secret steps ran in the order %q", order)
	}

	poolPresent, mounted, activated, stop = false, false, false, false
	reviewedDisk(t, f.s, f.root, "/dev/vdb", 8, 48, "7", "2048")
	status, err = f.s.firstStartStatus(f.args.Config)
	mustOK(t, err)
	if status.Status != "ready" || *status.RequiresDestructiveConfirmation || status.PlanReplaceable || status.Storage.Encryption == nil || *status.Storage.Encryption {
		t.Fatalf("the written disks must not be offered for erasure, and the choices are made: %+v %+v", status, status.Storage)
	}
	f.args.ConfirmPlanDigest, err = NewPlanDigest(status.PlanDigest)
	mustOK(t, err)
	f.args.AllowDestructiveStorage = false
	f.refreshSecrets(t)
	report, err := f.s.FirstRun(f.args)
	mustOK(t, err)
	if report.Status != "complete" || !report.Storage.CreatedPool || !report.Storage.CreatedDataset || !activated {
		t.Fatalf("%+v activated=%v", report, activated)
	}

	// Later disk changes concern neither the configuration nor the completion.
	f.s.Stat = func(string) (FileStat, error) { return FileStat{}, os.ErrNotExist }
	if status, err = f.s.firstStartStatus(f.args.Config); err != nil || status.Status == "configuration-invalid" {
		t.Fatalf("%+v %v", status, err)
	}
}

func TestStepsThatExistOnceStopInsteadOfRepeating(t *testing.T) {
	f := newFirstRunFixture(t)
	base := f.runner.handler
	f.runner.handler = func(argv []string, opts RunOpts, input string) (Completed, error) {
		if strings.Contains(strings.Join(argv, " "), "apply-accounts") {
			return exit(1, "stop here"), nil
		}
		return base(argv, opts, input)
	}
	_, err := f.s.FirstRun(f.args)
	mustErr(t, err, "stop here")
	mustOK(t, os.Remove(f.s.Cfg.KeepassDatabase))
	f.refreshSecrets(t)
	_, err = f.s.FirstRun(f.args)
	mustErr(t, err, "Completed setup step keepass-database no longer matches")
}

func TestAbandonFirstRun(t *testing.T) {
	steps := func(names ...string) func(map[string]any) {
		return func(d map[string]any) {
			recorded := map[string]any{}
			for _, name := range names {
				recorded[name] = map[string]any{"status": "complete"}
			}
			d["steps"] = recorded
		}
	}
	metadata := func(mutation string) func(map[string]any) {
		return func(d map[string]any) { d["metadata"] = map[string]any{"storageMutation": mutation} }
	}
	for _, tc := range []struct {
		name          string
		journal       map[string]any
		pool, dataset bool
		importable    string
		want          string
	}{
		{"no run", nil, false, false, "", "no unfinished first run"},
		{"complete", journalDocument("complete", ""), false, false, "", "no unfinished first run"},
		{"before storage", journalDocument("failed", "secret-initialization"), true, true, "", ""},
		{"failed pool creation", journalDocument("manual-recovery-required", "storage", metadata("create")), false, false, "   pool: other\n", ""},
		{"pool exists", journalDocument("manual-recovery-required", "storage", metadata("create")), true, false, "", "created the ZFS pool"},
		{"pool not imported", journalDocument("failed", "storage", metadata("create")), false, false, "   pool: tank\n     id: 1\n", "created the ZFS pool"},
		{"reused pool without dataset", journalDocument("failed", "storage", metadata("reuse")), true, false, "", ""},
		{"reused pool with dataset", journalDocument("failed", "storage", metadata("reuse"), steps("storage", "storage-runtime-preparation")), true, true, "", ""},
		{"accounts changed", journalDocument("failed", "x", steps("storage", "local-administrator")), false, false, "", "changed accounts"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, runner, root := newTestSetup(t)
			exists := map[bool]int{true: 0, false: 1}
			runner.handler = func(argv []string, _ RunOpts, _ string) (Completed, error) {
				switch {
				case argv[0] == "zpool":
					return Completed{ReturnCode: exists[tc.pool]}, nil
				case argv[0] == "zfs":
					return Completed{ReturnCode: exists[tc.dataset]}, nil
				case strings.HasSuffix(strings.Join(argv, " "), "-- zpool import"):
					return ok(tc.importable), nil
				}
				return Completed{}, nil
			}
			if tc.journal != nil {
				tc.journal["passwordVerifier"] = map[string]any{"salt": "x"}
				recorded, _ := tc.journal["metadata"].(map[string]any)
				if recorded == nil {
					recorded = map[string]any{}
					tc.journal["metadata"] = recorded
				}
				recorded["configPath"] = filepath.Join(root, "first-run.json")
				writeJSON(t, s.Cfg.JournalPath, tc.journal)
			}
			status, err := s.abandonFirstRun()
			if tc.want != "" {
				mustErr(t, err, tc.want)
				return
			}
			mustOK(t, err)
			if status.Status != "configuration-missing" {
				t.Fatalf("%+v", status)
			}
			if journal := readJSON(t, s.Cfg.JournalPath); journal["status"] != "cancelled" || journal["passwordVerifier"] != nil {
				t.Fatalf("%v", journal)
			}
			mustOK(t, s.rejectCompletedFirstRun())
		})
	}
}

func TestAdministratorNameMustNotBelongToTheSystem(t *testing.T) {
	s, _, _ := newTestSetup(t)
	home := "/var/lib/postgresql"
	s.LookupUser = func(name string) (UserInfo, error) {
		if home == "" {
			return UserInfo{}, user.UnknownUserError(name)
		}
		return UserInfo{Name: name, Home: home}, nil
	}
	mustErr(t, s.requireUnusedAdministrator(mustUser(t, "postgres")), "already an account")
	home = filepath.Join(s.Cfg.LocalHomeRoot(), "nasadmin")
	mustOK(t, s.requireUnusedAdministrator(mustUser(t, "nasadmin")))
	home = ""
	mustOK(t, s.requireUnusedAdministrator(mustUser(t, "nasadmin")))
	s.GroupExists = func(name string) (bool, error) { return name == "audio", nil }
	mustErr(t, s.requireUnusedAdministrator(mustUser(t, "audio")), "already a group")
}
