// Package installer is the text dialogue of the installer image. It asks for
// the system disk and the identity of the NAS, erases exactly the disk that was
// reviewed and confirmed, and installs the appliance. installrule decides.
package installer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/installrule"
	"github.com/TheDirepack/Nix-nas/go/internal/lineio"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
)

const (
	configuration = "etc/nixos/nixos-nas"
	// machineSettings is outside the configuration, so an update never meets a
	// changed file there.
	machineSettings = "etc/nixos/machine"
	binaryCache     = "https://cache.nixos.org"
	// minimumPassword is the length that setup asks of the administrator.
	minimumPassword = 12
	settingsBegin   = "  # Begin of the settings of this machine."
	settingsEnd     = "  # End of the settings of this machine."
)

// errCancelled ends the dialogue without a change.
var errCancelled = errors.New("cancelled")

// runner starts the tools of the installer image.
type runner interface {
	// show lets the operator see the output of the command.
	show(name string, args ...string) error
	output(name string, args ...string) (string, error)
	// hash returns the yescrypt hash of a password.
	hash(password secret.Secret) (secret.Secret, error)
}

// Installer is one run of the dialogue.
type Installer struct {
	// Source is the configuration that the image carries.
	Source string
	// Repository and Revision are where that configuration comes from. Revision
	// is empty for an image of uncommitted changes.
	Repository, Revision string
	// Work is a private directory in memory, Target the mount point.
	Work, Target string

	in       *lineio.Stdin
	out      io.Writer
	run      runner
	probe    probe
	sysBlock string
	uefi     bool
	serial   bool
	networks func() ([]network, error)
}

// Main runs the dialogue on the terminal of this process.
func Main(source, repository, revision string) error {
	if os.Geteuid() != 0 {
		return errors.New("the installer must run as root")
	}
	in := lineio.NewStdin(os.Stdin)
	if !in.IsTerminal() {
		return errors.New("the installer needs a terminal")
	}
	terminal, _ := os.Readlink("/proc/self/fd/0")
	i := &Installer{
		Source: source, Repository: repository, Revision: revision, Work: "/run/nas-installer", Target: "/mnt",
		in: in, out: os.Stdout, probe: probeDevice, sysBlock: storage.SysBlockRoot,
		uefi: isUEFI(), serial: terminal == "/dev/ttyS0", networks: networks,
	}
	i.say("\nNixOS NAS installer\n")
	i.say("It erases one disk of your choice and installs the NAS on it. It never touches")
	i.say("another disk. The NAS creates its storage pool later, in the browser.\n")
	if _, err := i.ask("Press Enter to begin, or type q for a shell", ""); err != nil {
		return err
	}
	if err := os.MkdirAll(i.Work, 0o700); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(i.Work, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("the installer already runs on another console of this machine")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	i.run = tools{ctx}
	return i.dialogue()
}

func (i *Installer) say(format string, args ...any) { fmt.Fprintf(i.out, format+"\n", args...) }

// line reads one line that is not a secret. The terminal does the editing.
func (i *Installer) line() (string, error) {
	var text []byte
	for len(text) <= lineio.MaxPlainLine {
		b, err := i.in.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return printable(string(text)), nil
		}
		text = append(text, b)
	}
	return "", errors.New("the line is too long")
}

// ask returns the answer, or preset for an empty line. q cancels everywhere.
func (i *Installer) ask(question, preset string) (string, error) {
	if preset != "" {
		question += " [" + preset + "]"
	}
	fmt.Fprint(i.out, question+": ")
	answer, err := i.line()
	switch {
	case err != nil:
		return "", err
	case answer == "q":
		return "", errCancelled
	case answer == "":
		return preset, nil
	}
	return answer, nil
}

// askUntil repeats a question until accept agrees.
func (i *Installer) askUntil(question, preset, complaint string, accept func(string) bool) (string, error) {
	for {
		answer, err := i.ask(question, preset)
		if err != nil || accept(answer) {
			return answer, err
		}
		i.say("  %s", complaint)
	}
}

// choose returns the index of a listed entry. The operator must type a number,
// so an accidental Enter never picks a disk.
func (i *Installer) choose(question string, count int) (int, error) {
	answer, err := i.askUntil(question, "", fmt.Sprintf("Type a number from 1 to %d.", count), func(text string) bool {
		number, err := strconv.Atoi(text)
		return err == nil && 1 <= number && number <= count
	})
	if err != nil {
		return 0, err
	}
	number, err := strconv.Atoi(answer)
	return number - 1, err
}

// plan is everything that the operator reviewed.
type plan struct {
	disk         disk
	settings     installrule.Settings
	password     secret.Secret
	host, hostID string
}

func (i *Installer) dialogue() error {
	if err := i.requireNetwork(); err != nil {
		return err
	}
	chosen, err := i.chooseDisk()
	if err != nil {
		return err
	}
	reviewed, err := i.gather(chosen)
	if err != nil {
		return err
	}
	defer reviewed.password.Destroy()
	if err := i.prepare(reviewed.settings); err != nil {
		return err
	}
	target, parts, err := i.confirm(reviewed.disk)
	if err != nil {
		return err
	}
	if err := i.install(target, parts, reviewed); err != nil {
		return fmt.Errorf("%w\n\nThe disk is erased but the NAS is not installed. Correct the problem and run nas-installer again", err)
	}
	return nil
}

func (i *Installer) requireNetwork() error {
	for {
		i.say("Checking the connection to %s ...", binaryCache)
		if _, err := i.run.output("nix", "store", "info", "--store", binaryCache); err == nil {
			return nil
		}
		i.say("  The installer downloads most of the NAS and cannot reach that server.")
		i.say("  Connect a network cable with internet access. For fixed addresses, type q and use nmtui.")
		if _, err := i.ask("Press Enter to try again", ""); err != nil {
			return err
		}
	}
}

func (i *Installer) chooseDisk() (disk, error) {
	for {
		all, err := i.disks()
		if err != nil {
			return disk{}, err
		}
		if len(all) == 0 {
			return disk{}, errors.New("this machine has no disk")
		}
		i.say("\nSystem disk. Everything on it will be lost. Do not pick a disk for your files:")
		i.say("the NAS never uses its system disk for the storage pool.\n")
		for number, one := range all {
			i.say("  %d  %s  %s  serial %s", number+1, one.size(), orUnknown(one.model), orUnknown(one.Serial))
			i.say("     now %s, holds: %s", one.node, one.contents)
			i.say("     %s", verdictText(installrule.Judge(one.Disk)))
		}
		index, err := i.choose("Number of the system disk", len(all))
		if err != nil {
			return disk{}, err
		}
		verdict := installrule.Judge(all[index].Disk)
		if verdict == installrule.Usable || verdict == installrule.NeedsPoolConsent {
			return all[index], nil
		}
		i.say("  This disk is %s.", verdictText(verdict))
	}
}

func orUnknown(text string) string {
	if text == "" {
		return "unknown"
	}
	return text
}

type network struct {
	name, address, state string
}

// networks lists the wired interfaces with hardware behind them.
func networks() ([]network, error) {
	const root = "/sys/class/net"
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var found []network
	for _, entry := range entries {
		name := entry.Name()
		if _, err := os.Stat(filepath.Join(root, name, "device")); err != nil || !installrule.Interface(name) {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, name, "wireless")); err == nil {
			continue
		}
		one := network{name: name, state: "no cable"}
		// Reading the carrier of an interface that is down fails.
		carrier, err := os.ReadFile(filepath.Join(root, name, "carrier")) // #nosec G304 -- an entry of /sys/class/net
		if err == nil && strings.TrimSpace(string(carrier)) == "1" {
			one.state = "connected"
		}
		if device, err := net.InterfaceByName(name); err == nil {
			one.address = device.HardwareAddr.String()
			if addresses, err := device.Addrs(); err == nil {
				for _, address := range addresses {
					one.address += " " + address.String()
				}
			}
		}
		found = append(found, one)
	}
	sort.SliceStable(found, func(a, b int) bool { return found[a].state < found[b].state })
	return found, nil
}

func (i *Installer) chooseNetwork() (string, error) {
	found, err := i.networks()
	if err != nil {
		return "", err
	}
	if len(found) == 0 {
		return "", errors.New("this machine has no wired network interface")
	}
	i.say("\nTrusted network. Only this interface may reach the pages, SSH and the file shares.\n")
	for number, one := range found {
		i.say("  %d  %s  %s  %s", number+1, one.name, one.state, one.address)
	}
	index, err := i.choose("Number of the interface of your home network", len(found))
	if err != nil {
		return "", err
	}
	return found[index].name, nil
}

func (i *Installer) gather(chosen disk) (plan, error) {
	iface, err := i.chooseNetwork()
	if err != nil {
		return plan{}, err
	}
	answers := installrule.Answers{Interface: iface, BootDisk: chosen.Device.Path}
	i.say("")
	answers.Host, err = i.askUntil("Name of the NAS", "nas",
		"Use lowercase letters, digits and inner hyphens, at most 63 characters.", installrule.Host)
	if err != nil {
		return plan{}, err
	}
	i.say("\nRecovery administrator. This Linux account can repair the NAS at the console while")
	i.say("it is locked. It is not the administrator that you create in the browser later.\n")
	answers.Administrator, err = i.askUntil("Name of the recovery administrator", "recovery",
		"Use lowercase letters, digits, _ and -, at most 32 characters, and not root, nobody or akadmin.", installrule.Administrator)
	if err != nil {
		return plan{}, err
	}
	password, err := i.askPassword()
	if err != nil {
		return plan{}, err
	}
	i.say("\nWith a public SSH key this account can also sign in over the network. You can add")
	i.say("one later in /etc/nixos/machine/local.nix.")
	if answers.Key, err = i.askKey(); err != nil {
		return plan{}, err
	}
	if answers.HostID, err = hostID(rand.Reader); err != nil {
		return plan{}, err
	}
	settings, refused := installrule.Accept(answers)
	if refused != installrule.NoField {
		return plan{}, fmt.Errorf("an answer cannot be written to local.nix (field %d)", refused)
	}
	i.say("\nReview\n")
	i.say("  Name of the NAS         %s   (https://%s.local/)", answers.Host, answers.Host)
	i.say("  Trusted interface       %s", answers.Interface)
	i.say("  Recovery administrator  %s", answers.Administrator)
	i.say("  SSH key                 %s", map[bool]string{true: "none", false: "yes"}[answers.Key == ""])
	i.say("  Host ID for ZFS         %s   (write it down)", answers.HostID)
	i.say("  Firmware                %s", map[bool]string{true: "UEFI, systemd-boot", false: "legacy BIOS, GRUB"}[i.uefi])
	return plan{disk: chosen, settings: settings, password: password, host: answers.Host, hostID: answers.HostID}, nil
}

// hostID draws a host ID. installrule refuses three of all values, so a source
// that gives one of them several times in a row is broken.
func hostID(random io.Reader) (string, error) {
	raw := make([]byte, 4)
	for range 8 {
		if _, err := io.ReadFull(random, raw); err != nil {
			return "", err
		}
		if id := hex.EncodeToString(raw); installrule.HostID(id) {
			return id, nil
		}
	}
	return "", errors.New("the random source of this computer gives no usable host ID")
}

func (i *Installer) askPassword() (secret.Secret, error) {
	for {
		first, err := i.in.Prompt(fmt.Sprintf("Password, at least %d characters (not shown): ", minimumPassword))
		if err != nil {
			i.say("  The password could not be read. Do not use control characters.")
			if errors.Is(err, io.EOF) {
				return secret.Secret{}, err
			}
			continue
		}
		if first.RuneCount() < minimumPassword {
			first.Destroy()
			i.say("  The password is too short.")
			continue
		}
		second, err := i.in.Prompt("The same password again: ")
		if err != nil {
			first.Destroy()
			return secret.Secret{}, err
		}
		same := first.Equal(second)
		second.Destroy()
		if same {
			return first, nil
		}
		first.Destroy()
		i.say("  The two passwords differ.")
	}
}

func (i *Installer) askKey() (string, error) {
	for {
		answer, err := i.ask("Public SSH key, or Enter for none", "")
		if err != nil || answer == "" {
			return "", err
		}
		// The comment has no function and may hold any text.
		if fields := strings.Fields(answer); len(fields) >= 2 && installrule.Key(fields[0]) {
			key := fields[0] + " " + fields[1]
			file := filepath.Join(i.Work, "key.pub")
			if err := os.WriteFile(file, []byte(key+"\n"), 0o600); err != nil {
				return "", err
			}
			if shown, err := i.run.output("ssh-keygen", "-l", "-f", file); err == nil {
				i.say("  %s", printable(shown))
				return key, nil
			}
		}
		i.say("  This is not an OpenSSH public key.")
	}
}

// splice replaces the marked part of the shipped local.nix.
func splice(shipped, block string) (string, error) {
	before, rest, begun := strings.Cut(shipped, settingsBegin)
	_, after, ended := strings.Cut(rest, settingsEnd)
	if !begun || !ended || strings.Contains(after, settingsBegin) || strings.Contains(after, settingsEnd) {
		return "", errors.New("local.nix of this image has no single part for the settings of a machine")
	}
	return before + settingsBegin + "\n" + block + settingsEnd + after, nil
}

// prepare writes the configuration and evaluates it before anything is erased,
// so a name that NixOS refuses costs no data.
func (i *Installer) prepare(settings installrule.Settings) error {
	i.say("\nChecking the configuration. Nothing is erased yet ...")
	tree, machine := i.staged(configuration), i.staged(machineSettings)
	if err := os.RemoveAll(machine); err != nil {
		return err
	}
	if err := i.fetchConfiguration(tree); err != nil {
		return err
	}
	// #nosec G301 -- like /etc/nixos on every NixOS
	if err := os.Mkdir(machine, 0o755); err != nil {
		return err
	}
	shipped, err := os.ReadFile(filepath.Join(tree, "machine/local.nix")) // #nosec G304 -- a file of the image
	if err != nil {
		return err
	}
	local, err := splice(string(shipped), installrule.Block(settings, installrule.Machine{UEFI: i.uefi, SerialConsole: i.serial}))
	if err != nil {
		return err
	}
	hardware, err := i.run.output("nixos-generate-config", "--no-filesystems", "--show-hardware-config")
	if err != nil {
		return err
	}
	const provisional = `{ ... }: { imports = [ ./hardware-scan.nix ]; fileSystems."/" = { device = "/dev/disk/by-label/nixos"; fsType = "ext4"; }; }` + "\n"
	for name, text := range map[string]string{
		"local.nix": local, "hardware-scan.nix": hardware + "\n", "hardware-configuration.nix": provisional,
	} {
		// #nosec G306 -- the configuration holds no secret and is readable in the store anyway
		if err := os.WriteFile(filepath.Join(machine, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if _, err := i.run.output("nix", "eval", "--raw", "--no-write-lock-file", "--override-input", "machine", "path:"+machine,
		tree+"#nixosConfigurations.nas.config.system.build.toplevel.drvPath"); err != nil {
		return fmt.Errorf("NixOS refuses this configuration, see above. Nothing was erased: %w", err)
	}
	return nil
}

// staged is the copy in memory of a directory below /etc/nixos.
func (i *Installer) staged(directory string) string {
	return filepath.Join(i.Work, filepath.Base(directory))
}

// fetchConfiguration makes tree a clone at the revision of the image, so that
// nas-update can follow the project. The files of the image are enough for an
// installation when that revision cannot be cloned.
func (i *Installer) fetchConfiguration(tree string) error {
	if err := os.RemoveAll(tree); err != nil {
		return err
	}
	if i.Revision != "" {
		err := i.run.show("git", "clone", "--quiet", "--branch", "main", i.Repository, tree)
		if err == nil {
			_, err = i.run.output("git", "-C", tree, "merge-base", "--is-ancestor", i.Revision, "HEAD")
		}
		if err == nil {
			err = i.run.show("git", "-C", tree, "reset", "--quiet", "--hard", i.Revision)
		}
		if err == nil {
			return nil
		}
		if err := os.RemoveAll(tree); err != nil {
			return err
		}
	}
	i.say("  This version is not on the main branch of the project, or the project cannot be")
	i.say("  reached. The NAS gets the files of this image. The maintenance guide says how to")
	i.say("  connect it to the updates of the project later.")
	if err := i.run.show("cp", "-a", "--no-preserve=ownership", i.Source, tree); err != nil {
		return err
	}
	return i.run.show("chmod", "-R", "u+w", tree)
}

// confirm asks for the name of the disk and reads the disk again afterwards.
func (i *Installer) confirm(reviewed disk) (installrule.Target, []string, error) {
	name := installrule.Name(reviewed.Disk)
	for {
		i.say("\nThis erases the following disk:\n")
		i.say("  Model    %s", orUnknown(reviewed.model))
		i.say("  Serial   %s", orUnknown(reviewed.Serial))
		i.say("  Size     %s", reviewed.size())
		i.say("  Path     %s", reviewed.Device.Path)
		i.say("  Holds    %s\n", reviewed.contents)
		var typed installrule.Consent
		var err error
		if typed.Erase, err = i.ask("Type  ERASE "+name+"  to go on, or q to stop", ""); err != nil {
			return installrule.Target{}, nil, err
		}
		if reviewed.Member {
			i.say("\n  This disk belongs to a storage pool, an array or a volume group. The other disks")
			i.say("  of that group may lose their data as well.")
			if typed.Pool, err = i.ask("Type  "+installrule.PoolPhrase+"  to go on", ""); err != nil {
				return installrule.Target{}, nil, err
			}
		}
		observed, err := i.observe(reviewed)
		if err != nil {
			return installrule.Target{}, nil, err
		}
		target, refusal := installrule.Authorize(reviewed.Disk, observed.Disk, typed)
		switch refusal {
		case installrule.Authorized:
			return target, observed.parts, nil
		case installrule.NotConfirmed, installrule.PoolNotConfirmed:
			i.say("\n  The text does not match. Nothing was erased.")
		case installrule.Changed, installrule.NotUsable:
			return installrule.Target{}, nil, errors.New("the disk changed after the review. Nothing was erased")
		}
	}
}

func (i *Installer) install(target installrule.Target, parts []string, reviewed plan) (result error) {
	hash, err := i.run.hash(reviewed.password)
	if err != nil {
		return err
	}
	defer hash.Destroy()
	i.say("\nErasing the disk ...")
	made, err := i.erase(target, parts, i.uefi)
	if err != nil {
		return err
	}
	if err := i.run.show("mount", "-t", "ext4", made.root, i.Target); err != nil {
		return err
	}
	swap := filepath.Join(i.Target, "swapfile")
	defer func() {
		// The appliance has no swap; the file only helped a small machine here.
		_ = i.run.show("swapoff", "--all")
		result = errors.Join(result, os.RemoveAll(swap), i.run.show("umount", "--recursive", i.Target))
		if result == nil {
			result = i.finish(reviewed.host, reviewed.hostID)
		}
	}()
	if i.uefi {
		boot := filepath.Join(i.Target, "boot")
		// #nosec G301 -- a mount point; the mount option protects the content
		if err := os.Mkdir(boot, 0o755); err != nil {
			return err
		}
		if err := i.run.show("mount", "-t", "vfat", "-o", "umask=0077", made.boot, boot); err != nil {
			return err
		}
	}
	if err := i.place(hash); err != nil {
		return err
	}
	for _, command := range [][]string{
		{"fallocate", "--length", "8GiB", swap}, {"chmod", "0600", swap}, {"mkswap", "--quiet", swap}, {"swapon", swap},
	} {
		if err := i.run.show(command[0], command[1:]...); err != nil {
			return err
		}
	}
	i.say("\nInstalling. This takes 10 minutes to an hour, depending on your connection ...")
	tree := filepath.Join(i.Target, configuration)
	if err := i.run.show("nixos-install", "--root", i.Target, "--flake", tree+"#nas",
		"--override-input", "machine", "path:"+filepath.Join(i.Target, machineSettings), "--no-root-passwd"); err != nil {
		return err
	}
	return i.run.show("bash", filepath.Join(tree, "scripts/enroll-installation.sh"), i.Target)
}

// place puts the configuration and the password hash onto the new system.
func (i *Installer) place(hash secret.Secret) error {
	hardware, err := i.run.output("nixos-generate-config", "--root", i.Target, "--show-hardware-config")
	if err != nil {
		return err
	}
	machine := i.staged(machineSettings)
	if err := os.Remove(filepath.Join(machine, "hardware-scan.nix")); err != nil {
		return err
	}
	// #nosec G306 -- the configuration holds no secret
	if err := os.WriteFile(filepath.Join(machine, "hardware-configuration.nix"), []byte(hardware+"\n"), 0o644); err != nil {
		return err
	}
	// #nosec G301 -- /etc/nixos is readable on every NixOS
	if err := os.MkdirAll(filepath.Join(i.Target, filepath.Dir(configuration)), 0o755); err != nil {
		return err
	}
	for _, directory := range []string{configuration, machineSettings} {
		if err := i.run.show("cp", "-a", i.staged(directory), filepath.Join(i.Target, directory)); err != nil {
			return err
		}
	}
	file := filepath.Join(i.Target, installrule.PasswordHashFile)
	// #nosec G301 -- the parents are ordinary system directories
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(file)), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	directory, err := os.OpenRoot(filepath.Dir(file))
	if err != nil {
		return err
	}
	return errors.Join(secret.WriteNewPrivateFile(directory, filepath.Base(file), hash), directory.Close())
}

func (i *Installer) finish(host, hostID string) error {
	if err := i.run.show("sync"); err != nil {
		return err
	}
	i.say("\nThe NAS is installed.\n")
	i.say("  1. Remove the installer stick and press Enter to restart.")
	i.say("  2. Use the Linux akadmin password on the NAS console. Record the ZFS host ID %s.", hostID)
	i.say("  3. Open https://%s.local/setup/. Follow the guide to trust the NAS certificate and read the separate Authentik akadmin password.", host)
	i.say("  4. Go on with \"Complete guided setup\" in the installation guide.\n")
	return nil
}

// Restart waits for the operator and restarts the machine.
func Restart() error {
	i := &Installer{in: lineio.NewStdin(os.Stdin), out: os.Stdout, run: tools{context.Background()}}
	if _, err := i.ask("Press Enter to restart, or type q for a shell", ""); err != nil {
		return err
	}
	return i.run.show("systemctl", "reboot")
}

// Cancelled reports that the operator left the dialogue.
func Cancelled(err error) bool { return errors.Is(err, errCancelled) || errors.Is(err, io.EOF) }

// tools runs the programs on PATH, which the image fixes.
type tools struct{ ctx context.Context }

func (t tools) command(name string, args []string) *exec.Cmd {
	cmd := exec.CommandContext(t.ctx, name, args...) // #nosec G204 -- fixed tools; every operand is a listed device, a fixed path or a checked setting
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 30 * time.Second
	return cmd
}

func (t tools) show(name string, args ...string) error {
	cmd := t.command(name, args)
	cmd.Stdout = os.Stdout
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s failed: %w", name, err)
	}
	return nil
}

func (t tools) output(name string, args ...string) (string, error) {
	cmd := t.command(name, args)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s failed: %w", name, err)
	}
	return strings.TrimRight(out.String(), "\n"), nil
}

func (t tools) hash(password secret.Secret) (secret.Secret, error) {
	command := cmdexec.New("mkpasswd", cmdexec.Word("--method=yescrypt"), cmdexec.Word("--stdin")).
		WithStdin(secret.Exact(password)).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit)
	raw, result, err := cmdexec.NewOS().RunSecret(t.ctx, command)
	defer raw.Destroy()
	if err != nil {
		return secret.Secret{}, err
	}
	hash := secret.TrimTrailingNewlines(raw)
	if !result.OK() || hash.Empty() {
		return secret.Secret{}, errors.New("mkpasswd failed")
	}
	return hash, nil
}
