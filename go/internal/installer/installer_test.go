package installer

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
)

const (
	key      = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICITestFixtureOnlyKeyMaterial000000000000000"
	password = "recovery password 1"
	system   = byID + "ata-SYSTEM_S1"
)

// machine is a computer with an installer stick, a mounted disk, a former pool
// member and an empty disk. It records what would run.
type machine struct {
	t      *testing.T
	target string
	ran    []string
	// swapped replaces the empty disk after it was listed once.
	swapped bool
	listed  int
}

func (m *machine) show(name string, args ...string) error {
	m.ran = append(m.ran, name+" "+strings.Join(args, " "))
	switch name {
	case "git":
		return exec.Command(name, args...).Run()
	case "cp":
		return os.CopyFS(args[len(args)-1], os.DirFS(args[len(args)-2]))
	case "fallocate":
		return os.WriteFile(args[2], nil, 0o600)
	}
	return nil
}

func (m *machine) output(name string, args ...string) (string, error) {
	switch name {
	case "git":
		out, err := exec.Command(name, args...).Output()
		return strings.TrimSpace(string(out)), err
	case "lsblk":
		m.listed++
		return `{"blockdevices":[
{"path":"/dev/sda","id-link":"usb-Stick_U1","maj:min":"8:0","type":"disk","mountpoints":["/iso"],"model":"Stick","serial":"U1","ro":false},
{"path":"/dev/sdb","id-link":"ata-SYSTEM_S1","maj:min":"8:16","type":"disk","mountpoints":[null],"model":"SYS\u001b[2JTEM","serial":"S1","ro":false,
 "children":[{"path":"/dev/sdb1","id-link":"ata-SYSTEM_S1-part1","maj:min":"8:17","type":"part","mountpoints":[null],"model":null,"serial":null,"ro":false}]},
{"path":"/dev/sdc","id-link":"ata-POOL_P1","maj:min":"8:32","type":"disk","mountpoints":[null],"model":"POOL","serial":"P1","ro":false},
{"path":"/dev/sdd","id-link":"ata-TWIN","maj:min":"8:48","type":"disk","mountpoints":[null],"model":"TWIN","serial":"T","ro":false},
{"path":"/dev/sde","id-link":"ata-TWIN","maj:min":"8:64","type":"disk","mountpoints":[null],"model":"TWIN","serial":"T","ro":false},
{"path":"/dev/fd0","id-link":"platform-floppy.0","maj:min":"2:0","type":"disk","mountpoints":[null],"model":null,"serial":null,"ro":false},
{"path":"/dev/sr0","id-link":null,"maj:min":"11:0","type":"rom","mountpoints":[null],"model":"DVD","serial":null,"ro":false}]}`, nil
	case "wipefs":
		if args[len(args)-1] == "/dev/sdc" {
			return `{"signatures":[{"device":"sdc","type":"zfs_member","label":"tank"},{"device":"sdc","type":"zfs_member","label":"tank"}]}`, nil
		}
		if args[len(args)-1] == "/dev/fd0" {
			return "", errors.New("wipefs failed: exit status 1")
		}
		return "", nil
	case "nixos-generate-config":
		return "# " + strings.Join(args, " "), nil
	}
	m.ran = append(m.ran, name+" "+strings.Join(args, " "))
	return "", nil
}

func (m *machine) hash(password secret.Secret) (secret.Secret, error) {
	return secret.FromBytes([]byte(fmt.Sprintf("$y$hash-of-%d", password.Len()))), nil
}

// destroyed are the commands that write to a disk.
func (m *machine) destroyed() (found []string) {
	for _, command := range m.ran {
		if strings.Contains(command, "/dev/") {
			found = append(found, command)
		}
	}
	return found
}

func newMachine(t *testing.T, uefi bool, typed ...string) (*Installer, *machine, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	block := filepath.Join(root, "block")
	size := fmt.Sprint(500 * 1000 * 1000 * 2)
	for _, number := range []string{"8:0", "8:16", "8:32", "8:48", "8:64", "2:0"} {
		directory := filepath.Join(block, number)
		must(t, os.MkdirAll(filepath.Join(directory, "queue"), 0o700))
		must(t, os.WriteFile(filepath.Join(directory, "queue/zoned"), []byte("none\n"), 0o600))
		must(t, os.WriteFile(filepath.Join(directory, "size"), []byte(size+"\n"), 0o600))
		must(t, os.WriteFile(filepath.Join(directory, "diskseq"), []byte("7\n"), 0o600))
	}
	source := filepath.Join(root, "source")
	must(t, os.MkdirAll(filepath.Join(source, "machine"), 0o700))
	shipped, err := os.ReadFile("../../../machine/local.nix")
	must(t, err)
	must(t, os.WriteFile(filepath.Join(source, "machine/local.nix"), shipped, 0o600))
	read, write, err := os.Pipe()
	must(t, err)
	t.Cleanup(func() { read.Close() })
	_, err = write.WriteString(strings.Join(typed, "\n") + "\n")
	must(t, err)
	must(t, write.Close())
	m := &machine{t: t, target: filepath.Join(root, "mnt")}
	must(t, os.Mkdir(m.target, 0o700))
	must(t, os.Mkdir(filepath.Join(root, "work"), 0o700))
	out := &bytes.Buffer{}
	numbers := map[string]string{
		"/dev/sda": "8:0", "/dev/sdb": "8:16", "/dev/sdc": "8:32", "/dev/sdd": "8:48", "/dev/sde": "8:64", "/dev/fd0": "2:0",
		byID + "usb-Stick_U1": "8:0", system: "8:16", byID + "ata-POOL_P1": "8:32", byID + "platform-floppy.0": "2:0",
	}
	return &Installer{
		Source: source, Work: filepath.Join(root, "work"), Target: m.target,
		in: lineio.NewStdin(read), out: out, run: m, sysBlock: block, uefi: uefi, serial: !uefi,
		probe: func(path string) (string, bool, error) {
			if m.swapped && m.listed > 1 {
				must(t, os.WriteFile(filepath.Join(block, "8:16", "diskseq"), []byte("8\n"), 0o600))
			}
			return numbers[path], path == "/dev/sda", nil
		},
		networks: func() ([]network, error) { return []network{{name: "enp1s0", state: "connected"}}, nil },
	}, m, out
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// answers picks a disk and answers everything up to the confirmation.
func answers(disk string, rest ...string) []string {
	return append([]string{disk, "1", "Bad_Name", "attic", "root", "rescue", "short", password, "other password 1", password, password, key + " me@laptop"}, rest...)
}

func TestInstallsOnTheConfirmedDiskOnly(t *testing.T) {
	for _, uefi := range []bool{true, false} {
		// 1 is the stick, 4 has a twin with the same name, and 6 is an empty floppy drive.
		i, m, out := newMachine(t, uefi, append([]string{"1", "4", "6"}, answers("2", "ERASE S2", "ERASE S1")...)...)
		must(t, i.dialogue())
		if strings.Contains(out.String(), "\x1b") {
			t.Error("the name of a disk reached the terminal unfiltered")
		}
		if !strings.Contains(out.String(), "does not match") {
			t.Error("the wrong confirmation was not refused")
		}
		commands := strings.Join(m.ran, "\n")
		evaluated, erased := strings.Index(commands, "nix eval"), strings.Index(commands, "wipefs --all --force /dev/sdb1 "+system)
		if evaluated < 0 || erased < evaluated || strings.Index(commands, "nixos-install") < erased {
			t.Errorf("order of the commands:\n%s", commands)
		}
		for _, command := range m.destroyed() {
			for _, other := range []string{"/dev/sda", "/dev/sdc", "/dev/sdd", "/dev/sde"} {
				if strings.Contains(command, other) {
					t.Errorf("touched another disk: %s", command)
				}
			}
		}
		if !strings.Contains(commands, "--override-input machine path:"+filepath.Join(m.target, machineSettings)+" ") {
			t.Errorf("installed without the settings of the machine:\n%s", commands)
		}
		if strings.Contains(commands, "bios_grub") == uefi || strings.Contains(commands, "mkfs.fat") != uefi {
			t.Errorf("wrong layout for the firmware:\n%s", commands)
		}
		raw, err := os.ReadFile(filepath.Join(m.target, machineSettings, "local.nix"))
		must(t, err)
		local := string(raw)
		for text, want := range map[string]bool{
			`networking.hostName = "attic";`:                                   true,
			`nas.trustedInterfaces = [ "enp1s0" ];`:                            true,
			`users.users."rescue" = {`:                                         true,
			`openssh.authorizedKeys.keys = [ "` + key + `" ];`:                 true,
			`boot.loader.systemd-boot.enable = true;`:                          uefi,
			`boot.loader.grub.device = "` + system + `";`:                      !uefi,
			`boot.kernelParams = [ "console=tty0" "console=ttyS0,115200n8" ];`: !uefi,
			`"00000000"`:                     false,
			`me@laptop`:                      false,
			`system.stateVersion = "26.05";`: true,
		} {
			if strings.Contains(local, text) != want {
				t.Errorf("uefi=%v: %q in local.nix is not %v", uefi, text, want)
			}
		}
		hash := filepath.Join(m.target, "var/lib/nas/recovery-password-hash")
		if info, err := os.Stat(hash); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("password hash: %v %v", info, err)
		}
		if _, err := os.Stat(filepath.Join(m.target, "swapfile")); err == nil {
			t.Error("the swap file stayed")
		}
		if strings.Contains(commands+out.String()+local, password) {
			t.Error("the password left the dialogue")
		}
	}
}

func TestErasesNothingWithoutAuthority(t *testing.T) {
	for name, tc := range map[string]struct {
		swapped bool
		typed   []string
		want    string
	}{
		"left at the confirmation":  {false, answers("2", "ERASE", "q"), "cancelled"},
		"input ended":               {false, answers("2"), "EOF"},
		"disk replaced meanwhile":   {true, answers("2", "ERASE S1"), "changed after the review"},
		"pool member not confirmed": {false, answers("3", "ERASE P1", "yes", "ERASE P1", "q"), "cancelled"},
	} {
		i, m, _ := newMachine(t, true, tc.typed...)
		m.swapped = tc.swapped
		if err := i.dialogue(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
		if found := m.destroyed(); len(found) != 0 {
			t.Errorf("%s: %v", name, found)
		}
	}
	i, m, _ := newMachine(t, true, answers("3", "ERASE P1", "DESTROY POOL")...)
	must(t, i.dialogue())
	if commands := strings.Join(m.destroyed(), "\n"); !strings.Contains(commands, "wipefs --all --force "+byID+"ata-POOL_P1") {
		t.Errorf("a confirmed pool member was not erased:\n%s", commands)
	}
}

// The NAS follows the project from the revision of the image, not from the
// newest one, and its checkout is clean although the machine has its settings.
func TestConfigurationIsACloneAtTheRevisionOfTheImage(t *testing.T) {
	for name, known := range map[string]bool{"published": true, "unpublished": false} {
		t.Run(name, func(t *testing.T) {
			i, m, _ := newMachine(t, true, answers("2", "ERASE S1")...)
			git := func(args ...string) string {
				t.Helper()
				out, err := m.output("git", append([]string{"-C", i.Source, "-c", "user.name=T", "-c", "user.email=t@example.com"}, args...)...)
				must(t, err)
				return out
			}
			git("init", "-q", "-b", "main")
			git("add", ".")
			git("commit", "-q", "-m", "image")
			i.Repository, i.Revision = i.Source, git("rev-parse", "HEAD")
			git("commit", "-q", "--allow-empty", "-m", "newer")
			if !known {
				i.Revision = strings.Repeat("1", 40)
				i.Source = t.TempDir()
				must(t, os.CopyFS(filepath.Join(i.Source, "machine"), os.DirFS("../../../machine")))
			}
			must(t, i.dialogue())
			tree := filepath.Join(m.target, configuration)
			if _, err := os.Stat(filepath.Join(tree, ".git")); (err == nil) != known {
				t.Fatalf("clone: %v", err)
			}
			if !known {
				return
			}
			at := func(args ...string) string {
				t.Helper()
				out, err := m.output("git", append([]string{"-C", tree}, args...)...)
				must(t, err)
				return out
			}
			if got := at("rev-parse", "HEAD"); got != i.Revision {
				t.Errorf("at %s instead of %s", got, i.Revision)
			}
			if got := at("status", "--porcelain") + at("rev-parse", "--abbrev-ref", "@{upstream}"); got != "origin/main" {
				t.Errorf("state of the checkout: %s", got)
			}
		})
	}
}

// repeated is a broken random source that gives the same bytes again and again.
type repeated []byte

func (r repeated) Read(p []byte) (int, error) { return copy(p, r), nil }

func TestHostIDEndsWithABrokenRandomSource(t *testing.T) {
	if id, err := hostID(repeated{0x84, 0x25, 0xe3, 0x49}); err == nil {
		t.Errorf("a published host ID: %s", id)
	}
	if id, err := hostID(io.MultiReader(bytes.NewReader(make([]byte, 4)), repeated{0xc1, 0xa0, 0x5e, 0xed})); err != nil || id != "c1a05eed" {
		t.Errorf("the second draw: %q, %v", id, err)
	}
	if _, err := hostID(bytes.NewReader(nil)); err == nil {
		t.Error("an empty random source")
	}
}
