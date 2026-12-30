package storagelife

// @ import "github.com/TheDirepack/Nix-nas/go/internal/hardening"

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

type blkidDevice struct {
	Device string
	UUID   string
}

// validUUID accepts an ASCII hex/hyphen LUKS UUID that cannot start with '-'.
//
// @ ensures res ==> len(uuid) > 0 && len(uuid) <= 128 && uuid[0] != '-'
// @ decreases
func validUUID(uuid string) (res bool) {
	if len(uuid) == 0 || len(uuid) > 128 || uuid[0] == '-' {
		return false
	}
	// @ invariant 0 <= i && i <= len(uuid)
	// @ decreases len(uuid) - i
	for i := 0; i < len(uuid); i++ {
		c := uuid[i]
		isHex := ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
		if !isHex && c != '-' {
			return false
		}
	}
	return true
}

// parseBlkidOutput extracts LUKS2 and Btrfs devices labeled with pool from
// `blkid -o export` output.
//
// @ ensures forall i int :: { &luks[i] } 0 <= i && i < len(luks) ==> acc(&luks[i])
// @ ensures forall i int :: { &btrfs[i] } 0 <= i && i < len(btrfs) ==> acc(&btrfs[i])
// @ decreases
func parseBlkidOutput(output, pool string) (luks, btrfs []blkidDevice) {
	lines := strings.Split(output, "\n")
	dev, fstype, uuid, label := "", "", "", ""
	// @ invariant 0 <= i && i <= len(lines)+1
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ invariant forall j int :: { &luks[j] } 0 <= j && j < len(luks) ==> acc(&luks[j])
	// @ invariant forall j int :: { &btrfs[j] } 0 <= j && j < len(btrfs) ==> acc(&btrfs[j])
	// @ decreases len(lines) + 1 - i
	for i := 0; i <= len(lines); i++ {
		line := ""
		if i < len(lines) {
			line = strings.TrimSpace(lines[i])
		}
		if line == "" {
			if dev != "" && label == pool {
				if fstype == "crypto_LUKS" && validUUID(uuid) {
					luks = append( /*@ perm(1/2), @*/ luks, blkidDevice{Device: dev, UUID: uuid})
				} else if fstype == "btrfs" {
					btrfs = append( /*@ perm(1/2), @*/ btrfs, blkidDevice{Device: dev, UUID: uuid})
				}
			}
			dev, fstype, uuid, label = "", "", "", ""
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "DEVNAME":
			dev = val
		case "TYPE":
			fstype = val
		case "UUID":
			uuid = val
		case "LABEL":
			label = val
		}
	}
	return luks, btrfs
}

// parseBtrfsShowCounts reads Total devices and present devid lines for pool
// from `btrfs filesystem show` output.
//
// @ ensures total >= 0 && present >= 0
// @ decreases
func parseBtrfsShowCounts(output, pool string) (total, present int) {
	lines := strings.Split(output, "\n")
	inPool := false
	// @ invariant 0 <= i && i <= len(lines)
	// @ invariant total >= 0 && present >= 0
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ decreases len(lines) - i
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "Label:") {
			inPool = strings.Contains(line, "'"+pool+"'")
			continue
		}
		if !inPool {
			continue
		}
		if strings.HasPrefix(line, "Total devices ") {
			fields := strings.Fields(strings.TrimPrefix(line, "Total devices "))
			if len(fields) > 0 {
				if n, err := strconv.Atoi(fields[0]); err == nil && n >= 0 {
					total = n
				}
			}
		} else if strings.HasPrefix(line, "devid") {
			present++
		}
	}
	return total, present
}

// parseBtrfsDFProfiles parses `btrfs filesystem df` lines and returns the data
// and metadata profiles (lowercased).
//
// @ decreases
func parseBtrfsDFProfiles(output string) (dataProfile, metaProfile string) {
	lines := strings.Split(output, "\n")
	// @ invariant 0 <= i && i <= len(lines)
	// @ invariant forall j int :: { &lines[j] } 0 <= j && j < len(lines) ==> acc(&lines[j])
	// @ decreases len(lines) - i
	for i := 0; i < len(lines); i++ {
		head, _, ok := strings.Cut(lines[i], ":")
		if !ok {
			continue
		}
		kind, prof, ok := strings.Cut(head, ",")
		if !ok {
			continue
		}
		kind = strings.ToLower(strings.TrimSpace(kind))
		prof = strings.ToLower(strings.TrimSpace(prof))
		switch kind {
		case "data":
			if dataProfile == "" || prof != "single" {
				dataProfile = prof
			}
		case "metadata":
			if metaProfile == "" || prof != "single" {
				metaProfile = prof
			}
		}
	}
	return dataProfile, metaProfile
}

// subvolPath returns the Btrfs subvolume path below the pool (e.g. "nas" for "tank/nas").
//
// @ requires len(pool)+1 < len(volume)
// @ decreases
func subvolPath(pool, volume string) string {
	return volume[len(pool)+1:]
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ ensures err == nil ==> forall i int :: { &luks[i] } 0 <= i && i < len(luks) ==> acc(&luks[i])
// @ ensures err == nil ==> forall i int :: { &btrfs[i] } 0 <= i && i < len(btrfs) ==> acc(&btrfs[i])
func (a *app) discoverBtrfs(ctx context.Context) (luks, btrfs []blkidDevice, err error) {
	result, err := a.runRoot(ctx, cmdexec.Root(a.cfg().Blkid, cmdexec.Word("-o"), cmdexec.Word("export")).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err != nil {
		return nil, nil, err
	}
	if !result.OK() && result.Code != 2 {
		return nil, nil, exitError(result.Code)
	}
	luks, btrfs = parseBlkidOutput(string(result.Stdout), a.cfg().Pool)
	return luks, btrfs, nil
}

// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ requires len(args) >= 1
// @ requires forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
func (a *app) retryRoot(ctx context.Context, program cmdexec.Program, args ...string) error {
	command := cmdexec.Root(program, words([]string(args))...).Stderr(cmdexec.Capture).Stdout(cmdexec.Capture)
	// @ invariant acc(a.RunnerMem(), _) && acc(command.Inv(), _)
	// @ invariant forall i int :: { &args[i] } 0 <= i && i < len(args) ==> acc(&args[i], _)
	// @ invariant 1 <= attempt && attempt <= 120
	// @ decreases 120 - attempt
	for attempt := 1; ; attempt++ {
		result, err := a.runRoot(ctx, command)
		if err != nil || result.OK() {
			return err
		}
		if attempt == 120 {
			fmt.Fprint(os.Stderr, string(result.Stdout), string(result.Stderr))
			return fmt.Errorf("timed out waiting for %s %s", string(program), args[len(args)-1])
		}
		if err := waitRetry(ctx); err != nil {
			return err
		}
	}
}

// openLUKSDevices reads the staged key once and opens every closed LUKS2 member
// via stdin (never argv or disk).
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
// @ preserves forall i int :: { &luksDevs[i] } 0 <= i && i < len(luksDevs) ==> acc(&luksDevs[i], _)
func (a *app) openLUKSDevices(ctx context.Context, luksDevs []blkidDevice) error {
	key, err := secret.ReadStagedKey(a.cfg().KeyFile)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()
	// @ invariant 0 <= i && i <= len(luksDevs) && acc(a.RunnerMem(), _) && key.Inner().Mem()
	// @ invariant forall j int :: { &luksDevs[j] } 0 <= j && j < len(luksDevs) ==> acc(&luksDevs[j], _)
	// @ decreases len(luksDevs) - i
	for i := 0; i < len(luksDevs); i++ {
		dev := luksDevs[i]
		mapper := "nas-" + a.cfg().Pool + "-" + dev.UUID
		if _, statErr := os.Stat("/dev/mapper/" + mapper); statErr == nil {
			continue
		}
		payload := secret.Exact(key)
		openArgs := words([]string{"open", "--type", "luks2", "--key-file", "-", "--keyfile-size", "64", "--", dev.Device, mapper})
		cmd := cmdexec.New(a.cfg().Cryptsetup, openArgs...).WithStdin(payload).Stderr(cmdexec.Inherit)
		res, openErr := a.run(ctx, cmd)
		// @ unfold cmd.Inv()
		payload.Destroy()
		if err := commandError(openErr, res); err != nil {
			return fmt.Errorf("open LUKS2 device %s: %w", dev.Device, err)
		}
	}
	return nil
}

// mountDegradedBtrfs mounts a Btrfs pool with missing devices read-only first,
// reads its live profiles, and applies the Gobra-proved degraded-mount rule.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) mountDegradedBtrfs(ctx context.Context, device, subvol string, total, present int) error {
	roOpts := "degraded,ro,noatime,compress=zstd,space_cache=v2,subvol=" + subvol
	if err := a.root(ctx, a.cfg().Mount, "-t", "btrfs", "-o", roOpts, "--", device, a.cfg().Mountpoint); err != nil {
		return fmt.Errorf("degraded read-only mount of Btrfs pool %s: %w", a.cfg().Pool, err)
	}
	dfRes, dfErr := a.runRoot(ctx, cmdexec.Root(a.cfg().Btrfs, words([]string{"filesystem", "df", a.cfg().Mountpoint})...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(dfErr, dfRes); err != nil {
		_ = a.root(ctx, a.cfg().Umount, "--", a.cfg().Mountpoint)
		return fmt.Errorf("read Btrfs profiles on %s: %w", a.cfg().Mountpoint, err)
	}
	dataProf, metaProf := parseBtrfsDFProfiles(string(dfRes.Stdout))
	switch storageplanrule.BtrfsDegradedMount(dataProf, metaProf, total, present) {
	case storageplanrule.MountDegradedRW:
		if err := a.root(ctx, a.cfg().Mount, "-o", "remount,rw", a.cfg().Mountpoint); err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("remount degraded Btrfs pool %s read-write: %w", a.cfg().Pool, err)
			}
			// The kernel refuses this when a single chunk was on the missing disk. The
			// data that is left can still be read, but a new disk needs a writable pool.
			fmt.Fprintf(os.Stderr, "WARNING: Btrfs pool %s stays mounted degraded read-only (%d of %d devices present), because the kernel refused read-write: %v. Replacing the disk needs read-write too, so it cannot work. Copy the data that can still be read to another pool. If the missing disk still works, connect it again; otherwise create the pool anew and restore it.\n", a.cfg().Pool, present, total, err)
			return nil
		}
		fmt.Fprintf(os.Stderr, "WARNING: Btrfs pool %s mounted degraded read-write (%d of %d devices present); replace the missing disk.\n", a.cfg().Pool, present, total)
		return nil
	case storageplanrule.MountDegradedRO:
		fmt.Fprintf(os.Stderr, "WARNING: Btrfs pool %s mounted degraded read-only (%d of %d devices present) to prevent single-chunk fallback; replace the missing disk.\n", a.cfg().Pool, present, total)
		return nil
	case storageplanrule.MountNormal, storageplanrule.MountRefuse:
		_ = a.root(ctx, a.cfg().Umount, "--", a.cfg().Mountpoint)
		return fmt.Errorf("refusing degraded mount of Btrfs pool %s (%s/%s, %d of %d devices present)", a.cfg().Pool, dataProf, metaProf, present, total)
	default:
		_ = a.root(ctx, a.cfg().Umount, "--", a.cfg().Mountpoint)
		return fmt.Errorf("refusing degraded mount of Btrfs pool %s (%s/%s, %d of %d devices present)", a.cfg().Pool, dataProf, metaProf, present, total)
	}
}

// btrfsUnlock opens any LUKS2 members of the Btrfs pool using the staged key
// via stdin (never argv/disk), scans Btrfs devices, and applies the Gobra-proved
// degraded-mount decision rule.
//
// @ requires ctx != nil && acc(a.RunnerMem(), _)
// @ ensures acc(a.RunnerMem(), _)
func (a *app) btrfsUnlock(ctx context.Context) error {
	luksDevs, btrfsDevs, err := a.discoverBtrfs(ctx)
	if err != nil {
		return fmt.Errorf("discover Btrfs pool %s: %w", a.cfg().Pool, err)
	}
	if len(luksDevs) > 0 {
		if err := a.openLUKSDevices(ctx, luksDevs); err != nil {
			return err
		}
		if err := a.root(ctx, a.cfg().Btrfs, "device", "scan"); err != nil {
			return fmt.Errorf("btrfs device scan: %w", err)
		}
		_, btrfsDevs, err = a.discoverBtrfs(ctx)
		if err != nil {
			return fmt.Errorf("discover unlocked Btrfs pool %s: %w", a.cfg().Pool, err)
		}
	}
	mpCheck, err := a.run(ctx, cmdexec.New(a.cfg().MountpointTool, words([]string{"--quiet", "--", a.cfg().Mountpoint})...))
	if err == nil && mpCheck.OK() {
		return nil
	}
	if len(btrfsDevs) == 0 {
		return fmt.Errorf("no Btrfs devices found for pool %s", a.cfg().Pool)
	}
	if err := a.root(ctx, a.cfg().Install, "-d", "-m", "0755", a.cfg().Mountpoint); err != nil {
		return fmt.Errorf("create mountpoint %s: %w", a.cfg().Mountpoint, err)
	}
	device := btrfsDevs[0].Device
	showRes, err := a.runRoot(ctx, cmdexec.Root(a.cfg().Btrfs, words([]string{"filesystem", "show", device})...).Stdout(cmdexec.Capture).Stderr(cmdexec.Inherit))
	if err := commandError(err, showRes); err != nil {
		return fmt.Errorf("inspect Btrfs pool %s: %w", a.cfg().Pool, err)
	}
	total, present := parseBtrfsShowCounts(string(showRes.Stdout), a.cfg().Pool)
	// Validated Volume always has Pool + "/" + non-empty subvolume path.
	if len(a.cfg().Pool)+1 >= len(a.cfg().Volume) {
		return errors.New("invalid Btrfs volume name")
	}
	subvol := subvolPath(a.cfg().Pool, a.cfg().Volume)
	if total > 0 && present < total {
		if err := a.mountDegradedBtrfs(ctx, device, subvol, total, present); err != nil {
			return err
		}
	} else {
		rwOpts := "rw,noatime,compress=zstd,space_cache=v2,subvol=" + subvol
		if err := a.root(ctx, a.cfg().Mount, "-t", "btrfs", "-o", rwOpts, "--", device, a.cfg().Mountpoint); err != nil {
			return fmt.Errorf("mount Btrfs pool %s: %w", a.cfg().Pool, err)
		}
	}
	result, err := a.run(ctx, cmdexec.New(a.cfg().MountpointTool, words([]string{"--quiet", "--", a.cfg().Mountpoint})...))
	return commandError(err, result)
}

// btrfsLock stops protected services, unmounts the Btrfs mountpoint, and closes
// all LUKS2 dm-crypt mappings of the pool.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) btrfsLock(ctx context.Context) error {
	luksDevs, _, err := a.discoverBtrfs(ctx)
	if err != nil {
		return err
	}
	if len(luksDevs) == 0 {
		return fmt.Errorf("%s is not encrypted", a.cfg().Volume)
	}
	if err := a.stopServices(ctx); err != nil {
		return err
	}
	mpCheck, err := a.run(ctx, cmdexec.New(a.cfg().MountpointTool, words([]string{"--quiet", "--", a.cfg().Mountpoint})...))
	if err == nil && mpCheck.OK() {
		if err := a.retryRoot(ctx, a.cfg().Umount, "--", a.cfg().Mountpoint); err != nil {
			return err
		}
	}
	// @ invariant 0 <= i && i <= len(luksDevs) && acc(a.RunnerMem(), _)
	// @ invariant forall j int :: { &luksDevs[j] } 0 <= j && j < len(luksDevs) ==> acc(&luksDevs[j])
	// @ decreases len(luksDevs) - i
	for i := 0; i < len(luksDevs); i++ {
		mapper := "nas-" + a.cfg().Pool + "-" + luksDevs[i].UUID
		if _, statErr := os.Stat("/dev/mapper/" + mapper); statErr != nil {
			continue
		}
		if err := a.retryRoot(ctx, a.cfg().Cryptsetup, "close", "--", mapper); err != nil {
			return err
		}
	}
	fmt.Println("Btrfs volume unmounted and LUKS2 devices closed. Run nas-secrets activate to unlock it again.")
	return nil
}

// btrfsMountExisting is a no-op because nas.existingDatasets is ZFS-specific.
//
// @ requires ctx != nil
// @ preserves acc(a.RunnerMem(), _)
func (a *app) btrfsMountExisting(ctx context.Context) error { return nil }

// btrfsCreate creates the managed subvolume on an already-mounted Btrfs pool.
//
// @ requires ctx != nil && acc(hardening.DumpsDisabled(), _)
// @ preserves acc(a.RunnerMem(), _)
func (a *app) btrfsCreate(ctx context.Context) error {
	if !a.administrator(ctx) && !(os.Geteuid() == 0 && os.Getenv("NAS_SETUP_ALLOW_ROOT") == "1") {
		return errors.New("run this as the wizard-created Linux administrator or through authorized root setup")
	}
	return a.btrfsUnlock(ctx)
}

// btrfsExport verifies the KeePassXC storage key against every present LUKS2
// member of the Btrfs pool and writes a root-only recovery key file.
//
// @ requires ctx != nil && acc(hardening.DumpsDisabled(), _)
// @ preserves acc(a.RunnerMem(), _)
func (a *app) btrfsExport(ctx context.Context, output string) error {
	if !a.administrator(ctx) {
		return errors.New("run this as the wizard-created Linux administrator")
	}
	luksDevs, _, err := a.discoverBtrfs(ctx)
	if err != nil {
		return err
	}
	if len(luksDevs) == 0 {
		return fmt.Errorf("%s is not encrypted", a.cfg().Volume)
	}
	key, err := a.readKey(ctx)
	if err != nil {
		return err
	}
	defer key.Secret().Destroy()
	// @ invariant 0 <= i && i <= len(luksDevs) && acc(a.RunnerMem(), _) && key.Inner().Mem()
	// @ invariant forall j int :: { &luksDevs[j] } 0 <= j && j < len(luksDevs) ==> acc(&luksDevs[j])
	// @ decreases len(luksDevs) - i
	for i := 0; i < len(luksDevs); i++ {
		payload := secret.Exact(key)
		testArgs := words([]string{"open", "--test-passphrase", "--type", "luks2", "--key-file", "-", "--keyfile-size", "64", "--", luksDevs[i].Device})
		cmd := cmdexec.New(a.cfg().Cryptsetup, testArgs...).WithStdin(payload).Stderr(cmdexec.Inherit)
		res, testErr := a.run(ctx, cmd)
		// @ unfold cmd.Inv()
		payload.Destroy()
		if err := commandError(testErr, res); err != nil {
			return fmt.Errorf("the stored key does not unlock LUKS2 device %s: %w", luksDevs[i].Device, err)
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// @ unfold acc(a.RunnerMem(), _)
	result, err := a.runner.PublishRecoveryKey(context.WithoutCancel(ctx), cmdexec.Program(self), cmdexec.Word(output), key)
	// @ fold acc(a.RunnerMem(), _)
	if err := commandError(err, result); err != nil {
		return err
	}
	fmt.Printf("Wrote a root-only recovery key to %s. Store it offline and test it before relying on encryption.\n", output)
	return nil
}
