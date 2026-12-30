package storage

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/cmdexec"
	"github.com/TheDirepack/Nix-nas/go/internal/secret"
	"github.com/TheDirepack/Nix-nas/go/internal/setuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// btrfs keeps a pool in Btrfs, optionally over per-disk LUKS2 dm-crypt mappings.
type btrfs struct {
	tools
	programs Programs
}

func (b btrfs) btrfsBin() string      { return cmp.Or(b.programs.Btrfs, "btrfs") }
func (b btrfs) cryptsetupBin() string { return cmp.Or(b.programs.Cryptsetup, "cryptsetup") }
func (b btrfs) blkidBin() string      { return cmp.Or(b.programs.Blkid, "blkid") }
func (b btrfs) findmntBin() string    { return cmp.Or(b.programs.Findmnt, "findmnt") }
func (b btrfs) mountBin() string      { return cmp.Or(b.programs.Mount, "mount") }
func (b btrfs) sshBin() string        { return cmp.Or(b.programs.SSH, "ssh") }
func (b btrfs) headerDir() string     { return cmp.Or(b.programs.HeaderBackupDir, LUKSHeaderDir) }
func (b btrfs) keyFile() string {
	return cmp.Or(b.programs.KeyFile, "/run/nas-secret-runtime/live/storage/key")
}

func (b btrfs) now() time.Time {
	if b.programs.Now != nil {
		return b.programs.Now().UTC()
	}
	return time.Now().UTC()
}

func (b btrfs) readKey(path string) (secret.HexKey, error) {
	if b.programs.KeyReader != nil {
		return b.programs.KeyReader(path)
	}
	return secret.ReadStagedKey(path)
}

func (b btrfs) runWithStdin(stdin *secret.Payload, argv ...string) (Result, error) {
	if b.programs.RunWithStdin != nil {
		return b.programs.RunWithStdin(stdin, argv...)
	}
	if len(argv) == 0 {
		return Result{}, errors.New("empty command")
	}
	args := make([]cmdexec.Arg, len(argv)-1)
	for i := 1; i < len(argv); i++ {
		args[i-1] = cmdexec.Word(argv[i])
	}
	cmd := cmdexec.New(cmdexec.Program(argv[0]), args...).Stdout(cmdexec.Capture).Stderr(cmdexec.Capture)
	if stdin != nil {
		cmd = cmd.WithStdin(*stdin)
	}
	res, err := cmdexec.NewOS().Run(context.Background(), cmd)
	return Result{Code: res.Code, Stdout: string(res.Stdout), Stderr: string(res.Stderr)}, err
}

func (b btrfs) streamPipe(sendArgv, recvArgv []string) error {
	if b.programs.StreamPipe != nil {
		return b.programs.StreamPipe(sendArgv, recvArgv)
	}
	if len(sendArgv) == 0 || len(recvArgv) == 0 {
		return errors.New("empty send or receive command")
	}
	sendCmd := exec.Command(sendArgv[0], sendArgv[1:]...) // #nosec G204 -- discrete btrfs/ssh arguments constructed from validated paths
	recvCmd := exec.Command(recvArgv[0], recvArgv[1:]...) // #nosec G204 -- discrete btrfs/ssh arguments constructed from validated paths
	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}
	sendCmd.Stdout, recvCmd.Stdin = writer, reader
	var sendErrBuf, recvErrBuf strings.Builder
	sendCmd.Stderr = &sendErrBuf
	recvCmd.Stderr = &recvErrBuf
	recvStart := recvCmd.Start()
	var sendStart error
	if recvStart == nil {
		sendStart = sendCmd.Start()
	}
	// Only the two programs may hold the pipe. With a reader left here, a sender
	// would wait forever after the receiver has ended.
	closed := errors.Join(reader.Close(), writer.Close())
	if recvStart != nil {
		return fmt.Errorf("start %s: %w", recvArgv[0], recvStart)
	}
	if sendStart != nil {
		_ = recvCmd.Process.Kill()
		_ = recvCmd.Wait()
		return fmt.Errorf("start %s: %w", sendArgv[0], sendStart)
	}
	sendErr, recvErr := sendCmd.Wait(), recvCmd.Wait()
	if sendErr != nil {
		sendErr = fmt.Errorf("btrfs send failed: %w: %s", sendErr, strings.TrimSpace(sendErrBuf.String()))
	}
	if recvErr != nil {
		recvErr = fmt.Errorf("btrfs receive failed: %w: %s", recvErr, strings.TrimSpace(recvErrBuf.String()))
	}
	// A receiver that ends early also breaks the sender, so its reason is first.
	return errors.Join(recvErr, sendErr, closed)
}

type btrfsDev struct {
	Devid string
	Size  uint64
	Used  uint64
	Path  string
}

type btrfsFS struct {
	Label        string
	UUID         string
	TotalDevices int
	Devices      []btrfsDev
	Missing      bool
}

type btrfsMount struct {
	Target  string
	Source  string
	Options string
}

func splitVolume(volume string) (pool, subvol string) {
	pool, subvol, _ = strings.Cut(volume, "/")
	return pool, subvol
}

func hasMountOption(options, want string) bool {
	for opt := range strings.SplitSeq(options, ",") {
		if opt == want {
			return true
		}
	}
	return false
}

func mountOption(options, name string) string {
	for opt := range strings.SplitSeq(options, ",") {
		if val, ok := strings.CutPrefix(opt, name+"="); ok {
			return val
		}
	}
	return ""
}

func mountSubvol(options string) string {
	return strings.TrimPrefix(mountOption(options, "subvol"), "/")
}

func sourceDevice(source string) string {
	dev, _, _ := strings.Cut(source, "[")
	return dev
}

// parseBtrfsShow parses `btrfs filesystem show --raw` (or plain) output.
func parseBtrfsShow(output string) []btrfsFS {
	var list []btrfsFS
	var cur *btrfsFS
	flush := func() {
		if cur != nil {
			if cur.TotalDevices > len(cur.Devices) {
				cur.Missing = true
			}
			list = append(list, *cur)
			cur = nil
		}
	}
	for rawLine := range strings.Lines(output) {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Label:") {
			flush()
			fsInfo := &btrfsFS{}
			if rest, ok := strings.CutPrefix(line, "Label:"); ok {
				rest = strings.TrimSpace(rest)
				if strings.HasPrefix(rest, "'") {
					if label, after, ok := strings.Cut(rest[1:], "'"); ok {
						fsInfo.Label = label
						rest = after
					}
				} else if after, ok := strings.CutPrefix(rest, "none"); ok {
					rest = after
				}
				if _, after, ok := strings.Cut(rest, "uuid:"); ok {
					fsInfo.UUID = strings.TrimSpace(after)
				}
			}
			cur = fsInfo
			continue
		}
		if cur == nil {
			continue
		}
		if rest, ok := strings.CutPrefix(line, "Total devices "); ok {
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				if n, err := strconv.Atoi(fields[0]); err == nil {
					cur.TotalDevices = n
				}
			}
			continue
		}
		if strings.Contains(line, "Some devices missing") {
			cur.Missing = true
			continue
		}
		if strings.HasPrefix(line, "devid") {
			fields := strings.Fields(line)
			// Format: devid <id> size <bytes> used <bytes> path <dev>
			dev := btrfsDev{}
			for i := 0; i+1 < len(fields); i += 2 {
				switch fields[i] {
				case "devid":
					dev.Devid = fields[i+1]
				case "size":
					if v, err := strconv.ParseUint(fields[i+1], 10, 64); err == nil {
						dev.Size = v
					}
				case "used":
					if v, err := strconv.ParseUint(fields[i+1], 10, 64); err == nil {
						dev.Used = v
					}
				case "path":
					dev.Path = fields[i+1]
				}
			}
			if dev.Devid != "" {
				// "path  MISSING", and "path <missing disk> MISSING" in older versions.
				if strings.HasSuffix(line, " MISSING") {
					dev.Path = "MISSING"
					cur.Missing = true
				}
				cur.Devices = append(cur.Devices, dev)
			}
		}
	}
	flush()
	return list
}

func (b btrfs) showFilesystems(pool string) ([]btrfsFS, error) {
	args := []string{b.btrfsBin(), "filesystem", "show", "--raw"}
	if pool != "" {
		args = append(args, pool)
	}
	res, err := b.run(args...)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		reason := strings.TrimSpace(res.Stderr)
		if res.Code == 1 && (reason == "" || strings.Contains(reason, "not a valid") || strings.Contains(reason, "ERROR: not a btrfs") || strings.Contains(reason, "No valid Btrfs")) {
			return nil, nil
		}
		return nil, fmt.Errorf("btrfs filesystem show: exit status %d: %s", res.Code, reason)
	}
	found := parseBtrfsShow(res.Stdout)
	if pool == "" {
		return found, nil
	}
	var matched []btrfsFS
	for _, item := range found {
		if item.Label == pool || item.UUID == pool {
			matched = append(matched, item)
		}
	}
	return matched, nil
}

func (b btrfs) mounts() ([]btrfsMount, error) {
	res, err := b.run(b.findmntBin(), "-n", "-r", "-o", "TARGET,SOURCE,OPTIONS", "-t", "btrfs")
	if err != nil {
		return nil, err
	}
	if res.Code == 1 && strings.TrimSpace(res.Stderr) == "" {
		return nil, nil
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("findmnt: exit status %d: %s", res.Code, strings.TrimSpace(res.Stderr))
	}
	var out []btrfsMount
	for line := range strings.Lines(res.Stdout) {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		out = append(out, btrfsMount{Target: fields[0], Source: fields[1], Options: fields[2]})
	}
	return out, nil
}

// backs reports whether the mount is one of this filesystem. The name of a
// subvolume does not tell that, because another filesystem can have the same.
func (f btrfsFS) backs(m btrfsMount) bool {
	source := sourceDevice(m.Source)
	resolved, err := filepath.EvalSymlinks(source)
	if err != nil {
		resolved = source
	}
	return slices.ContainsFunc(f.Devices, func(dev btrfsDev) bool {
		if dev.Path == "" {
			return false
		}
		if dev.Path == source || dev.Path == resolved {
			return true
		}
		real, err := filepath.EvalSymlinks(dev.Path)
		return err == nil && real == resolved
	})
}

func (b btrfs) mountForFS(fsInfo btrfsFS, mounts []btrfsMount) (btrfsMount, bool) {
	var fallback *btrfsMount
	for i, m := range mounts {
		if !fsInfo.backs(m) {
			continue
		}
		if b.programs.StorageRoot != "" && m.Target == b.programs.StorageRoot {
			return m, true
		}
		if fallback == nil {
			fallback = &mounts[i]
		}
	}
	if fallback != nil {
		return *fallback, true
	}
	return btrfsMount{}, false
}

// poolMounts lists the mounts of the pool. There are none when it is absent.
func (b btrfs) poolMounts(pool string) ([]btrfsMount, error) {
	list, err := b.showFilesystems(pool)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	mounts, err := b.mounts()
	return slices.DeleteFunc(mounts, func(m btrfsMount) bool { return !list[0].backs(m) }), err
}

func (b btrfs) mountForPool(pool string) (btrfsFS, btrfsMount, error) {
	list, err := b.showFilesystems(pool)
	if err != nil {
		return btrfsFS{}, btrfsMount{}, err
	}
	if len(list) == 0 {
		return btrfsFS{}, btrfsMount{}, fmt.Errorf("btrfs pool %s is not present", pool)
	}
	mounts, err := b.mounts()
	if err != nil {
		return btrfsFS{}, btrfsMount{}, err
	}
	m, ok := b.mountForFS(list[0], mounts)
	if !ok {
		return list[0], btrfsMount{}, fmt.Errorf("btrfs pool %s is not mounted", pool)
	}
	return list[0], m, nil
}

// PoolPresent reports whether the pool is visible to Btrfs.
func (b btrfs) PoolPresent(pool string) (bool, error) {
	list, err := b.showFilesystems(pool)
	if err != nil {
		return false, err
	}
	return len(list) > 0, nil
}

// Pools lists the Btrfs filesystems present on the host.
func (b btrfs) Pools() ([]Pool, error) {
	list, err := b.showFilesystems("")
	if err != nil {
		return nil, err
	}
	mounts, err := b.mounts()
	if err != nil {
		return nil, err
	}
	pools := make([]Pool, 0, len(list))
	for _, item := range list {
		if item.Label == "" {
			continue
		}
		pool := Pool{Name: item.Label, Condition: Online, State: "ONLINE", UsedPercent: -1}
		if item.Missing {
			pool.Condition = Degraded
			pool.State = "DEGRADED"
		}
		if m, ok := b.mountForFS(item, mounts); ok {
			if hasMountOption(m.Options, "ro") {
				pool.Condition = Degraded
				pool.State = "DEGRADED"
			}
			space, err := b.usageBytes(m.Target)
			if err != nil {
				return nil, err
			}
			if total := space.Used + space.Free; total > 0 {
				pool.UsedPercent = percent(space.Used, total)
			}
			stats, err := b.deviceStats(m.Target)
			if err != nil {
				return nil, err
			}
			for _, errs := range stats {
				if errs > 0 {
					pool.Condition = Degraded
					pool.State = "DEGRADED"
				}
			}
		}
		pools = append(pools, pool)
	}
	return pools, nil
}

type dfEntry struct {
	Type    string `json:"bg-type"`
	Profile string `json:"bg-profile"`
	Total   uint64 `json:"total"`
	Used    uint64 `json:"used"`
}

func (b btrfs) profiles(mountpoint string) (dataProfile, metaProfile string, hasSingleChunks bool, err error) {
	res, err := b.run(b.btrfsBin(), "--format", "json", "filesystem", "df", mountpoint)
	if err != nil {
		return "", "", false, err
	}
	if res.Code == 0 {
		var doc struct {
			Entries []dfEntry `json:"filesystem-df"`
		}
		if json.Unmarshal([]byte(res.Stdout), &doc) == nil && len(doc.Entries) > 0 {
			for _, e := range doc.Entries {
				prof := strings.ToLower(e.Profile)
				switch strings.ToLower(e.Type) {
				case "data":
					if prof == "single" {
						hasSingleChunks = true
					}
					if dataProfile == "" || prof != "single" {
						dataProfile = prof
					}
				case "metadata":
					if prof == "single" {
						hasSingleChunks = true
					}
					if metaProfile == "" || prof != "single" {
						metaProfile = prof
					}
				}
			}
			return dataProfile, metaProfile, hasSingleChunks, nil
		}
	}
	// Fallback to plain-text `btrfs filesystem df`.
	out, err := b.answer(b.btrfsBin(), "filesystem", "df", mountpoint)
	if err != nil {
		return "", "", false, err
	}
	for line := range strings.Lines(out) {
		head, _, ok := strings.Cut(line, ":")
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
			if prof == "single" {
				hasSingleChunks = true
			}
			if dataProfile == "" || prof != "single" {
				dataProfile = prof
			}
		case "metadata":
			if prof == "single" {
				hasSingleChunks = true
			}
			if metaProfile == "" || prof != "single" {
				metaProfile = prof
			}
		}
	}
	return dataProfile, metaProfile, hasSingleChunks, nil
}

func (b btrfs) deviceStats(mountpoint string) (map[string]uint64, error) {
	res, err := b.run(b.btrfsBin(), "--format", "json", "device", "stats", mountpoint)
	if err != nil {
		return nil, err
	}
	if res.Code != 0 {
		return nil, fmt.Errorf("btrfs device stats: exit status %d: %s", res.Code, strings.TrimSpace(res.Stderr))
	}
	var doc struct {
		Stats []struct {
			Device         string      `json:"device"`
			Devid          json.Number `json:"devid"`
			WriteIO        json.Number `json:"write_io_errs"`
			ReadIO         json.Number `json:"read_io_errs"`
			FlushIO        json.Number `json:"flush_io_errs"`
			Corruption     json.Number `json:"corruption_errs"`
			GenerationErrs json.Number `json:"generation_errs"`
		} `json:"device-stats"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAnswer, err)
	}
	out := map[string]uint64{}
	parseNum := func(n json.Number) uint64 {
		v, _ := strconv.ParseUint(strings.TrimSpace(n.String()), 10, 64)
		return v
	}
	for _, row := range doc.Stats {
		total := parseNum(row.WriteIO) + parseNum(row.ReadIO) + parseNum(row.FlushIO) + parseNum(row.Corruption) + parseNum(row.GenerationErrs)
		out[row.Devid.String()] = total
	}
	return out, nil
}

// percentWord is the first percentage in a text.
func percentWord(text string) (int, bool) {
	for field := range strings.FieldsSeq(text) {
		if number, ok := strings.CutSuffix(strings.TrimRight(field, ",;"), "%"); ok {
			if f, err := strconv.ParseFloat(number, 64); err == nil && !math.IsNaN(f) {
				return int(min(max(f, 0), 100)), true
			}
		}
	}
	return 0, false
}

// activeTask names what moves data between the disks now. A replacement that is
// suspended and a balance that is paused do not run.
func (b btrfs) activeTask(mountpoint string) (task string, pct int, err error) {
	// "8.6% done, 0 write errs, 0 uncorr. read errs". Any other state starts with
	// "Started on" or "Never started".
	replace, err := b.answer(b.btrfsBin(), "replace", "status", "-1", mountpoint)
	if err != nil {
		return "", 0, err
	}
	if done, found := percentWord(replace); found && strings.Contains(replace, "% done") {
		return "resilver", done, nil
	}
	balance, err := b.run(b.btrfsBin(), "balance", "status", mountpoint)
	if err != nil {
		return "", 0, err
	}
	// Exit status 1 says that there is a balance, running or paused.
	if balance.Code != 0 && (balance.Code != 1 || !strings.Contains(balance.Stdout, "Balance on ")) {
		return "", 0, fmt.Errorf("btrfs balance status: exit status %d: %s", balance.Code, strings.TrimSpace(balance.Stderr))
	}
	if !strings.Contains(balance.Stdout, " is running") {
		return "", 0, nil
	}
	if left, found := percentWord(balance.Stdout); found {
		pct = 100 - left
	}
	return "expansion", pct, nil
}

func (b btrfs) scrubRunning(mountpoint string) (bool, error) {
	out, err := b.answer(b.btrfsBin(), "scrub", "status", mountpoint)
	if err != nil {
		return false, err
	}
	for line := range strings.Lines(out) {
		name, value, _ := strings.Cut(line, ":")
		// In its first seconds a scrub has no status yet, but a time that is left.
		if name == "Status" && strings.TrimSpace(value) == "running" || name == "Time left" {
			return true, nil
		}
	}
	return false, nil
}

// PoolDisks lists the Btrfs pools with their member devices.
func (b btrfs) PoolDisks() ([]PoolDisks, error) {
	list, err := b.showFilesystems("")
	if err != nil {
		return nil, err
	}
	mounts, err := b.mounts()
	if err != nil {
		return nil, err
	}
	pools := make([]PoolDisks, 0, len(list))
	for _, item := range list {
		if item.Label == "" {
			continue
		}
		state := "ONLINE"
		var notice string
		var task string
		var pct int
		// Only a mounted filesystem tells how it stores its data.
		var dataProfile string
		stats := map[string]uint64{}
		var growth uint64
		if m, ok := b.mountForFS(item, mounts); ok {
			if dataProfile, _, _, err = b.profiles(m.Target); err != nil {
				return nil, err
			}
			if stats, err = b.deviceStats(m.Target); err != nil {
				return nil, err
			}
			if task, pct, err = b.activeTask(m.Target); err != nil {
				return nil, err
			}
			if hasMountOption(m.Options, "ro") {
				state = "DEGRADED"
				notice = "The pool is mounted read-only because a disk is missing. Replace the missing disk to restore normal read-write operation."
				lost, err := b.onlyCopyLost(m.Target)
				if err != nil {
					return nil, err
				}
				if lost {
					notice = onlyCopyLostNotice
				}
			}
			if growth, err = b.deviceSlack(m.Target); err != nil {
				return nil, err
			}
		}
		var members []Member
		var totalErrors uint64
		for _, dev := range item.Devices {
			errs := stats[dev.Devid]
			totalErrors += errs
			devState := "ONLINE"
			if dev.Path == "" || dev.Path == "MISSING" {
				devState = "UNAVAIL"
			}
			if devState != "ONLINE" {
				state = "DEGRADED"
			}
			members = append(members, Member{
				ID:     dev.Devid,
				Path:   b.underlyingDevice(dev.Path),
				State:  devState,
				Errors: errs,
				Needed: dev.Size,
			})
		}
		missingCount := item.TotalDevices - len(item.Devices)
		if missingCount > 0 {
			state = "DEGRADED"
			for i := 0; i < missingCount; i++ {
				members = append(members, Member{
					ID:    "missing",
					Path:  "missing",
					State: "UNAVAIL",
				})
			}
		}
		if totalErrors > 0 && state == "ONLINE" {
			state = "DEGRADED"
		}
		group := Group{
			Name:       item.Label,
			Role:       "normal",
			Layout:     dataProfile,
			State:      state,
			Growth:     growth,
			Members:    members,
			redundancy: storageplanrule.LayoutRedundancy(dataProfile),
		}
		pools = append(pools, PoolDisks{
			Name:    item.Label,
			State:   state,
			Groups:  []Group{group},
			Task:    task,
			Percent: pct,
			Notice:  notice,
			Damaged: totalErrors,
		})
	}
	return pools, nil
}

// Layout reads the disks and redundancy of a Btrfs pool.
func (b btrfs) Layout(pool string) (Layout, error) {
	pools, err := b.PoolDisks()
	if err != nil {
		return Layout{}, err
	}
	for _, p := range pools {
		if p.Name != pool {
			continue
		}
		layout := Layout{}
		for _, g := range p.Groups {
			layout.Redundancy = g.redundancy
			for _, m := range g.Members {
				if m.Path != "" && m.Path != "missing" {
					layout.Devices = append(layout.Devices, m.Path)
				}
			}
		}
		if len(layout.Devices) == 0 {
			return Layout{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
		}
		slices.Sort(layout.Devices)
		return layout, nil
	}
	return Layout{}, fmt.Errorf("%w: pool %s not found", ErrAnswer, pool)
}

// Work names what mounted Btrfs pools are currently doing for hours, or is empty.
func (b btrfs) Work() (string, error) {
	list, err := b.showFilesystems("")
	if err != nil {
		return "", err
	}
	mounts, err := b.mounts()
	if err != nil {
		return "", err
	}
	for _, item := range list {
		m, ok := b.mountForFS(item, mounts)
		if !ok {
			continue
		}
		task, _, err := b.activeTask(m.Target)
		if err != nil {
			return "", err
		}
		switch task {
		case "resilver":
			return "the pool " + item.Label + " copies its data to another disk", nil
		case "expansion":
			return "the pool " + item.Label + " rebalances its data across disks", nil
		}
		if running, err := b.scrubRunning(m.Target); err != nil {
			return "", err
		} else if running {
			return "the pool " + item.Label + " checks its data", nil
		}
	}
	return "", nil
}

// CheckPool reports what is wrong with the Btrfs pool and its disks.
func (b btrfs) CheckPool(pool string) (Report, error) {
	pools, err := b.PoolDisks()
	if err != nil {
		return Report{}, err
	}
	at := slices.IndexFunc(pools, func(p PoolDisks) bool { return p.Name == pool })
	if at < 0 {
		return Report{Problems: []string{fmt.Sprintf("The pool %s is not present", pool)}}, nil
	}
	p := pools[at]
	var problems, devices []string
	if p.State != "ONLINE" {
		problems = append(problems, fmt.Sprintf("The pool %s is %s", pool, p.State))
	}
	if p.Notice != "" {
		problems = append(problems, p.Notice)
	}
	for _, g := range p.Groups {
		for _, m := range g.Members {
			if m.State != "ONLINE" {
				devices = append(devices, fmt.Sprintf("%s (%s): %s", m.Path, m.ID, m.State))
			} else if m.Errors > 0 {
				devices = append(devices, fmt.Sprintf("%s (%s): %d device error(s)", m.Path, m.ID, m.Errors))
			}
		}
	}
	if len(devices) > 0 && p.State == "ONLINE" {
		problems = append(problems, fmt.Sprintf("The pool %s has disk errors", pool))
	}
	// Check LUKS2 header backups when the pool uses LUKS2 encryption.
	if fsList, err := b.showFilesystems(pool); err == nil && len(fsList) > 0 {
		var uuids []string
		for _, d := range fsList[0].Devices {
			if uuid, ok := ParseMapperUUID(pool, d.Path); ok {
				uuids = append(uuids, uuid)
			}
		}
		if len(uuids) > 0 {
			missing, invalid := VerifyLUKSHeaderBackups(b.headerDir(), pool, uuids)
			if len(missing) > 0 {
				problems = append(problems, fmt.Sprintf("Missing LUKS2 header backup(s) for pool %s: %s", pool, strings.Join(missing, ", ")))
			}
			if len(invalid) > 0 {
				problems = append(problems, fmt.Sprintf("Invalid LUKS2 header backup(s) for pool %s: %s", pool, strings.Join(invalid, ", ")))
			}
		}
	}
	if len(problems) == 0 {
		return Report{Summary: fmt.Sprintf("The pool %s is ONLINE.", pool)}, nil
	}
	return Report{Problems: problems, Devices: devices}, nil
}

// Scrub starts a Btrfs scrub on the pool and returns once it has started.
func (b btrfs) Scrub(pool string) error {
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return err
	}
	_, err = b.answer(b.btrfsBin(), "scrub", "start", m.Target)
	return err
}

// Importable lists Btrfs pools present on disks that are not currently mounted.
func (b btrfs) Importable() ([]Importable, error) {
	res, err := b.run(b.blkidBin(), "-o", "export")
	if err != nil {
		return nil, err
	}
	if res.Code != 0 && res.Code != 2 {
		return nil, fmt.Errorf("blkid: exit status %d: %s", res.Code, strings.TrimSpace(res.Stderr))
	}
	mountedFS, _ := b.showFilesystems("")
	mounts, _ := b.mounts()
	mountedLabels := map[string]bool{}
	for _, item := range mountedFS {
		if _, ok := b.mountForFS(item, mounts); ok && item.Label != "" {
			mountedLabels[item.Label] = true
		}
	}
	byLabel := map[string]*Importable{}
	for _, entry := range storageplanrule.ParseBlkid(res.Stdout) {
		if (entry.Type != "btrfs" && entry.Type != "crypto_LUKS") || entry.Label == "" || mountedLabels[entry.Label] {
			continue
		}
		if _, seen := byLabel[entry.Label]; !seen {
			notice := ""
			if entry.Type == "crypto_LUKS" {
				notice = "Encrypted with LUKS2"
			}
			byLabel[entry.Label] = &Importable{Name: entry.Label, State: "ONLINE", Notice: notice}
		}
	}
	labels := make([]string, 0, len(byLabel))
	for label := range byLabel {
		labels = append(labels, label)
	}
	slices.Sort(labels)
	var out []Importable
	for _, label := range labels {
		out = append(out, *byLabel[label])
	}
	return out, nil
}

func (b btrfs) InspectPool(pool string) (Inspection, error) {
	list, err := b.showFilesystems(pool)
	if err != nil {
		return Inspection{}, err
	}
	if len(list) == 0 {
		return Inspection{}, fmt.Errorf("btrfs pool %s was not found", pool)
	}
	var total uint64
	for _, d := range list[0].Devices {
		total += d.Used
	}
	return Inspection{
		Volumes:  []Volume{{Name: pool, Kind: "filesystem", Used: total}},
		Blocking: []string{},
	}, nil
}

// AdoptPool registers devices of an existing Btrfs pool without mounting it.
func (b btrfs) AdoptPool(pool string, _ bool) error {
	if _, err := b.answer(b.btrfsBin(), "device", "scan"); err != nil {
		return err
	}
	present, err := b.PoolPresent(pool)
	if err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("btrfs pool %s was not found after device scan", pool)
	}
	return nil
}

// underlyingDevice resolves a /dev/mapper/nas-* dm-crypt device to its backing
// block device path, or returns path unchanged.
func (b btrfs) underlyingDevice(path string) string {
	if !strings.HasPrefix(path, "/dev/mapper/") {
		return path
	}
	res, err := b.run(b.cryptsetupBin(), "status", path)
	if err == nil && res.Code == 0 {
		for line := range strings.Lines(res.Stdout) {
			trimmed := strings.TrimSpace(line)
			if val, ok := strings.CutPrefix(trimmed, "device:"); ok {
				if dev := strings.TrimSpace(val); dev != "" {
					return dev
				}
			}
		}
	}
	// Fallback to sysfs dm slaves when running unprivileged.
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		base := filepath.Base(resolved)
		if entries, err := os.ReadDir(filepath.Join("/sys/block", base, "slaves")); err == nil && len(entries) == 1 {
			return "/dev/" + entries[0].Name()
		}
	}
	return path
}

func (b btrfs) luksCipher(dev string) (string, bool) {
	res, err := b.run(b.cryptsetupBin(), "status", dev)
	if err == nil && res.Code == 0 {
		isLUKS := false
		cipher := ""
		for line := range strings.Lines(res.Stdout) {
			trimmed := strings.TrimSpace(line)
			if val, ok := strings.CutPrefix(trimmed, "type:"); ok && strings.Contains(strings.TrimSpace(val), "LUKS") {
				isLUKS = true
			}
			if val, ok := strings.CutPrefix(trimmed, "cipher:"); ok {
				cipher = strings.TrimSpace(val)
			}
		}
		if isLUKS {
			if cipher == "" {
				cipher = "aes-xts-plain64"
			}
			return cipher, true
		}
		return "", false
	}
	// Unprivileged fallback via /sys/block/<dm>/dm/uuid.
	if strings.HasPrefix(dev, "/dev/mapper/") {
		if resolved, err := filepath.EvalSymlinks(dev); err == nil {
			uuidPath := filepath.Join("/sys/block", filepath.Base(resolved), "dm", "uuid")
			if raw, err := os.ReadFile(uuidPath); err == nil && strings.HasPrefix(strings.TrimSpace(string(raw)), "CRYPT-LUKS2-") { // #nosec G304 -- sysfs dm attribute
				return "aes-xts-plain64", true
			}
		}
	}
	return "", false
}

// structure builds the recovery Record for a Btrfs pool.
func (b btrfs) structure(pool, volume string) (Record, error) {
	list, err := b.showFilesystems(pool)
	if err != nil {
		return Record{}, err
	}
	if len(list) == 0 {
		return Record{}, fmt.Errorf("%w: pool %s not found", ErrAnswer, pool)
	}
	fsInfo := list[0]
	cipher, err := b.VolumeEncryption(volume)
	if err != nil {
		return Record{}, err
	}
	mounts, err := b.mounts()
	if err != nil {
		return Record{}, err
	}
	m, ok := b.mountForFS(fsInfo, mounts)
	if !ok {
		return Record{}, fmt.Errorf("btrfs pool %s is not mounted, so its layout is unknown", pool)
	}
	layout, _, _, err := b.profiles(m.Target)
	if err != nil {
		return Record{}, err
	}
	disks := make([]RecordedDisk, 0, fsInfo.TotalDevices)
	for _, dev := range fsInfo.Devices {
		uuid, _ := ParseMapperUUID(pool, dev.Path)
		disks = append(disks, RecordedDisk{
			ID:       dev.Devid,
			Path:     b.underlyingDevice(dev.Path),
			Size:     dev.Size,
			LUKSUUID: uuid,
			gone:     dev.Path == "" || dev.Path == "MISSING",
		})
	}
	for i := len(fsInfo.Devices); i < fsInfo.TotalDevices; i++ {
		disks = append(disks, RecordedDisk{ID: "missing", gone: true})
	}
	if len(disks) == 0 {
		return Record{}, fmt.Errorf("%w: pool %s has no disks", ErrAnswer, pool)
	}
	return Record{
		Backend:    b.name,
		Pool:       pool,
		Volume:     volume,
		Encryption: cipher,
		Groups:     []RecordedGroup{{Role: "normal", Layout: layout, Disks: disks}},
	}, nil
}

// prepareDiskForEncryptedPool formats rawDev with LUKS2 using the pool's
// staged key on stdin (never argv or disk), opens its dm-crypt mapper, and
// writes a compressed LUKS2 header backup.
func (b btrfs) prepareDiskForEncryptedPool(pool, cipher, rawDev string) (string, error) {
	if cipher == "" {
		cipher = "aes-xts-plain64"
	}
	key, err := b.readKey(b.keyFile())
	if err != nil {
		return "", fmt.Errorf("read staged storage key for LUKS2 format: %w", err)
	}
	defer key.Secret().Destroy()
	formatPayload := secret.Exact(key)

	fmtRes, err := b.runWithStdin(&formatPayload, b.cryptsetupBin(),
		"luksFormat", "--batch-mode", "--type", "luks2",
		"--cipher", cipher, "--key-size", "512",
		"--hash", "sha256", "--pbkdf", "argon2id",
		"--label", pool, "--subsystem", "nas-btrfs",
		"--key-file", "-", "--keyfile-size", "64", "--", rawDev,
	)
	formatPayload.Destroy()
	if err != nil {
		return "", fmt.Errorf("luksFormat %s: %w", rawDev, err)
	}
	if fmtRes.Code != 0 {
		return "", fmt.Errorf("cryptsetup luksFormat %s: exit status %d: %s", rawDev, fmtRes.Code, strings.TrimSpace(fmtRes.Stderr))
	}
	uuid, err := b.answer(b.cryptsetupBin(), "luksUUID", "--", rawDev)
	if err != nil {
		return "", fmt.Errorf("read LUKS2 UUID of %s: %w", rawDev, err)
	}
	if !storageplanrule.ValidLUKSUUID(uuid) {
		return "", fmt.Errorf("invalid LUKS2 UUID %q for %s", uuid, rawDev)
	}
	mapper := MapperName(pool, uuid)
	openPayload := secret.Exact(key)
	openRes, err := b.runWithStdin(&openPayload, b.cryptsetupBin(),
		"open", "--type", "luks2", "--key-file", "-", "--keyfile-size", "64", "--", rawDev, mapper,
	)
	openPayload.Destroy()
	if err != nil {
		return "", fmt.Errorf("open LUKS2 mapper %s: %w", mapper, err)
	}
	if openRes.Code != 0 {
		return "", fmt.Errorf("cryptsetup open %s: exit status %d: %s", rawDev, openRes.Code, strings.TrimSpace(openRes.Stderr))
	}
	if _, err := BackupLUKSHeader(b.run, b.cryptsetupBin(), b.headerDir(), pool, rawDev, uuid); err != nil {
		_, _ = b.run(b.cryptsetupBin(), "close", "--", mapper)
		return "", fmt.Errorf("backup LUKS2 header for %s: %w", rawDev, err)
	}
	return MapperPath(pool, uuid), nil
}

// AddGroup is unsupported on Btrfs because all devices belong to one pool.
func (b btrfs) AddGroup(string, string, setuprule.ApprovedDevices) error {
	return errors.New("btrfs pools do not use separate disk groups; add a disk directly to the pool instead")
}

const onlyCopyLostNotice = "Some data had its only copy on the missing disk, so the kernel keeps the pool read-only and no disk can be replaced or added. " +
	"Copy the data that can still be read to another pool. If the missing disk still works, connect it again; otherwise create the pool anew and restore it."

// onlyCopyLost reports whether the missing disk held a chunk without a second
// copy. The kernel then refuses every read-write mount of the pool.
func (b btrfs) onlyCopyLost(mountpoint string) (bool, error) {
	out, err := b.answer(b.btrfsBin(), "filesystem", "usage", "-b", mountpoint)
	if err != nil {
		return false, err
	}
	single := false
	for line := range strings.Lines(out) {
		if head, _, found := strings.Cut(line, ":"); found && strings.TrimLeft(line, " \t") == line {
			// Data,single: Size:2625634304, Used:1887436800 (71.88%)
			_, profile, _ := strings.Cut(head, ",")
			single = slices.Contains([]string{"single", "dup", "raid0"}, strings.ToLower(profile))
			continue
		}
		if fields := strings.Fields(line); single && len(fields) > 1 && fields[0] == "missing" {
			return true, nil
		}
	}
	return false, nil
}

// refuseUnwritable stops a change of the disks that cannot succeed before it
// erases one.
func (b btrfs) refuseUnwritable(m btrfsMount) error {
	if !hasMountOption(m.Options, "ro") {
		return nil
	}
	if lost, err := b.onlyCopyLost(m.Target); err != nil || lost {
		return cmp.Or(err, errors.New(onlyCopyLostNotice))
	}
	return nil
}

// Replace moves a Btrfs member's data to a replacement disk. Encrypted pools
// LUKS2-format the replacement with the pool key and back up its header; any
// single chunks created during degraded operation are balanced back to the
// pool's redundant profile afterwards.
func (b btrfs) Replace(pool, member string, disk setuprule.ApprovedDevices) error {
	paths := disk.Devices()
	if len(paths) != 1 {
		return errors.New("replacing a Btrfs disk requires exactly one replacement device")
	}
	fsInfo, m, err := b.mountForPool(pool)
	if err != nil {
		return err
	}
	if err := b.refuseUnwritable(m); err != nil {
		return err
	}
	cipher, err := b.VolumeEncryption(pool + "/nas")
	if err != nil {
		return err
	}
	var oldMapper string
	for _, d := range fsInfo.Devices {
		if d.Devid == member && strings.HasPrefix(d.Path, "/dev/mapper/") {
			oldMapper = strings.TrimPrefix(d.Path, "/dev/mapper/")
			break
		}
	}
	if err := b.Erase(disk); err != nil {
		return err
	}
	target := paths[0].Path
	if cipher != "" {
		target, err = b.prepareDiskForEncryptedPool(pool, cipher, target)
		if err != nil {
			return err
		}
	}
	wasReadOnly := hasMountOption(m.Options, "ro")
	if wasReadOnly {
		if _, err := b.answer(b.mountBin(), "-o", "remount,rw", m.Target); err != nil {
			err = fmt.Errorf("remount %s read-write for disk replace: %w", m.Target, err)
			return errors.Join(err, b.closeUnused(cipher, target))
		}
	}
	if _, err := b.answer(b.btrfsBin(), "replace", "start", "-B", "-f", member, target, m.Target); err != nil {
		if wasReadOnly {
			err = errors.Join(err, b.readOnlyAgain(m.Target))
		}
		return errors.Join(err, b.closeUnused(cipher, target))
	}
	if member != "" && member != "missing" {
		_, _ = b.answer(b.btrfsBin(), "filesystem", "resize", member+":max", m.Target)
	}
	err = b.rebalanceSingle(m.Target, fsInfo.TotalDevices)
	// The old disk has left the pool, whatever happened to the rebalance.
	if oldMapper != "" {
		_, _ = b.run(b.cryptsetupBin(), "close", "--", oldMapper)
	}
	return err
}

// rebalanceSingle gives the chunks that a degraded pool wrote without a second
// copy the redundancy of the others.
func (b btrfs) rebalanceSingle(mountpoint string, devices int) error {
	data, meta, hasSingle, err := b.profiles(mountpoint)
	if err != nil {
		return fmt.Errorf("the disk was replaced, but whether all data has its redundancy again is unknown: %w", err)
	}
	if !hasSingle || data == "" || data == "single" {
		return nil
	}
	meta = cmp.Or(meta, storageplanrule.BtrfsMetadataProfile(data, devices))
	if meta == "" || meta == "single" {
		meta = data
	}
	if _, err := b.answer(b.btrfsBin(), "balance", "start", "-dprofiles=single,convert="+data, "-mprofiles=single,convert="+meta, mountpoint); err != nil {
		return fmt.Errorf("rebalance single chunks after replace: %w", err)
	}
	return nil
}

// closeUnused closes the LUKS2 device of a new disk that did not join the pool.
func (b btrfs) closeUnused(cipher, device string) error {
	if cipher == "" {
		return nil
	}
	if _, err := b.answer(b.cryptsetupBin(), "close", "--", strings.TrimPrefix(device, "/dev/mapper/")); err != nil {
		return fmt.Errorf("close the unused LUKS2 device %s: %w", device, err)
	}
	return nil
}

func (b btrfs) readOnlyAgain(mountpoint string) error {
	if _, err := b.answer(b.mountBin(), "-o", "remount,ro", mountpoint); err != nil {
		return fmt.Errorf("restore read-only mount of %s: %w", mountpoint, err)
	}
	return nil
}

// Widen adds a disk to the Btrfs pool (LUKS2-formatting and backing up its
// header when encrypted) and converts a single-disk pool to RAID1.
func (b btrfs) Widen(pool string, group Group, disk setuprule.ApprovedDevices) error {
	paths := disk.Devices()
	if len(paths) != 1 {
		return errors.New("adding a disk to a Btrfs pool requires exactly one device")
	}
	_, m, err := b.mountForPool(pool)
	if err != nil {
		return err
	}
	if err := b.refuseUnwritable(m); err != nil {
		return err
	}
	cipher, err := b.VolumeEncryption(pool + "/nas")
	if err != nil {
		return err
	}
	if err := b.Erase(disk); err != nil {
		return err
	}
	target := paths[0].Path
	if cipher != "" {
		target, err = b.prepareDiskForEncryptedPool(pool, cipher, target)
		if err != nil {
			return err
		}
	}
	wasReadOnly := hasMountOption(m.Options, "ro")
	if wasReadOnly {
		if _, err := b.answer(b.mountBin(), "-o", "remount,rw", m.Target); err != nil {
			err = fmt.Errorf("remount %s read-write for adding a disk: %w", m.Target, err)
			return errors.Join(err, b.closeUnused(cipher, target))
		}
	}
	if _, err := b.answer(b.btrfsBin(), "device", "add", "-f", target, m.Target); err != nil {
		if wasReadOnly {
			err = errors.Join(err, b.readOnlyAgain(m.Target))
		}
		return errors.Join(err, b.closeUnused(cipher, target))
	}
	if group.Layout == "single" {
		// From here on the pool uses the new disk, so its LUKS2 device stays open.
		if _, err := b.answer(b.btrfsBin(), "balance", "start", "-dconvert=raid1", "-mconvert=raid1", m.Target); err != nil {
			if wasReadOnly {
				err = errors.Join(err, b.readOnlyAgain(m.Target))
			}
			return err
		}
	}
	return nil
}

// Grow expands LUKS2 mappings (if encrypted) and every Btrfs member to fill its device.
func (b btrfs) Grow(pool string, group Group) error {
	fsInfo, m, err := b.mountForPool(pool)
	if err != nil {
		return err
	}
	devPaths := map[string]string{}
	for _, d := range fsInfo.Devices {
		devPaths[d.Devid] = d.Path
	}
	for _, member := range group.Members {
		if member.ID == "" || member.ID == "missing" {
			continue
		}
		if livePath := devPaths[member.ID]; strings.HasPrefix(livePath, "/dev/mapper/") {
			mapper := strings.TrimPrefix(livePath, "/dev/mapper/")
			if _, err := b.answer(b.cryptsetupBin(), "resize", mapper); err != nil {
				return fmt.Errorf("resize LUKS2 mapper %s: %w", mapper, err)
			}
		}
		if _, err := b.answer(b.btrfsBin(), "filesystem", "resize", member.ID+":max", m.Target); err != nil {
			return err
		}
	}
	return nil
}

func (b btrfs) usageBytes(mountpoint string) (Space, error) {
	out, err := b.answer(b.btrfsBin(), "filesystem", "usage", "-b", mountpoint)
	if err != nil {
		return Space{}, err
	}
	var overallUsed, freeEst uint64
	dataRatio := 1.0
	for line := range strings.Lines(out) {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "Used:"):
			if fields := strings.Fields(strings.TrimPrefix(trimmed, "Used:")); len(fields) > 0 {
				if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil && overallUsed == 0 {
					overallUsed = v
				}
			}
		case strings.HasPrefix(trimmed, "Free (estimated):"):
			if fields := strings.Fields(strings.TrimPrefix(trimmed, "Free (estimated):")); len(fields) > 0 {
				if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					freeEst = v
				}
			}
		case strings.HasPrefix(trimmed, "Data ratio:"):
			if fields := strings.Fields(strings.TrimPrefix(trimmed, "Data ratio:")); len(fields) > 0 {
				if r, err := strconv.ParseFloat(fields[0], 64); err == nil && r > 0 {
					dataRatio = r
				}
			}
		}
	}
	usableUsed := uint64(float64(overallUsed) / dataRatio)
	return Space{Used: usableUsed, Free: freeEst}, nil
}

func (b btrfs) deviceSlack(mountpoint string) (uint64, error) {
	out, err := b.answer(b.btrfsBin(), "filesystem", "usage", "-b", mountpoint)
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(out) {
		trimmed := strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(trimmed, "Device slack:"); ok {
			if fields := strings.Fields(rest); len(fields) > 0 {
				if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					return v, nil
				}
			}
		}
	}
	return 0, nil
}

// BtrfsSysfs is where the kernel shows every mounted Btrfs filesystem.
const BtrfsSysfs = "/sys/fs/btrfs"

// BtrfsDeviceInPool reports whether the source of a mount is a device of the
// pool. Every user can ask it, without access to the devices.
func BtrfsDeviceInPool(sysfs, source, pool string) bool {
	if _, ok := ParseMapperUUID(pool, source); ok {
		return true
	}
	// The kernel names a mapper by its number, which a private /dev does not show.
	if strings.HasPrefix(source, "/dev/mapper/") {
		return false
	}
	labels, err := filepath.Glob(filepath.Join(sysfs, "*", "label"))
	if err != nil {
		return false
	}
	return slices.ContainsFunc(labels, func(name string) bool {
		label, err := os.ReadFile(name) // #nosec G304 -- one line of sysfs
		if err != nil || strings.TrimSuffix(string(label), "\n") != pool {
			return false
		}
		_, err = os.Stat(filepath.Join(filepath.Dir(name), "devices", filepath.Base(source)))
		return err == nil
	})
}
