package cloudsync

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsyncrule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

// Exit statuses of a run. systemd passes them to the recorder, so the unit
// that handles the credentials never writes the status that root reads.
const (
	exitFailed = 1
	exitUsage  = 2
	// ExitStopped ends a run that was stopped, for example by the lock.
	ExitStopped        = 20
	exitNotConfigured  = 21
	exitFolder         = 22
	exitDataset        = 23
	exitSourceUnknown  = 24
	exitSourceEmpty    = 25
	exitTargetUnknown  = 26
	exitDeletions      = 27
	rcloneDirNotFound  = 3
	stopGracePeriod    = 20 * time.Second
	maxConfigBytes     = 64 * 1024
	configFileName     = "rclone-config"
	unconfiguredMarker = "missing"
)

// refusals says what each refusal means and what to do about it.
var refusals = map[int]string{
	exitNotConfigured: "The vault has no usable rclone configuration. Store it with sudo nas-secrets set-cloud-sync-config, then run sudo nas-secrets activate.",
	exitFolder:        "The folder does not exist, is not a directory, or a link leads to it.",
	exitDataset:       "The folder is not on its expected ZFS dataset. Mount the dataset, or correct the option dataset.",
	exitSourceUnknown: "The files of the folder could not be counted.",
	exitSourceEmpty:   "The folder is empty, so a mirror would delete the copy. Restore the files, or delete the copy yourself.",
	exitTargetUnknown: "The files of the remote could not be counted.",
	exitDeletions:     "The mirror would delete more files than maxDelete and maxDeletePercent permit. Look at the missing files, then restore them or raise the limits.",
}

var verdictExits = map[cloudsyncrule.Verdict]int{
	cloudsyncrule.Undecided:        exitFailed,
	cloudsyncrule.Proceed:          0,
	cloudsyncrule.WrongDataset:     exitDataset,
	cloudsyncrule.SourceUnknown:    exitSourceUnknown,
	cloudsyncrule.SourceEmpty:      exitSourceEmpty,
	cloudsyncrule.TargetUnknown:    exitTargetUnknown,
	cloudsyncrule.TooManyDeletions: exitDeletions,
}

// Runner carries out one task as the unprivileged service user.
type Runner struct {
	Policy *Policy
	// Credentials and Runtime are the private directories of the unit.
	Credentials, Runtime string
	Mountinfo            string
	// Btrfs is where the kernel shows the mounted Btrfs filesystems.
	Btrfs string
	Log   io.Writer
}

// Run executes a task and returns the exit status of the unit.
func (r *Runner) Run(ctx context.Context, name string) int {
	status := r.run(ctx, r.Policy.Tasks[name])
	if ctx.Err() != nil {
		fmt.Fprintln(r.Log, "The run was stopped. The next run continues.")
		return ExitStopped
	}
	if reason := refusals[status]; reason != "" {
		fmt.Fprintln(r.Log, "Refused: "+reason)
	}
	return status
}

func (r *Runner) run(ctx context.Context, task Task) int {
	config, err := r.writeConfig()
	if err != nil {
		fmt.Fprintln(r.Log, err)
		return exitNotConfigured
	}
	if err := checkFolder(r.Policy.ShareRoot, task.Folder); err != nil {
		fmt.Fprintln(r.Log, err)
		return exitFolder
	}
	local, direction := task.path(r.Policy.ShareRoot), directions[task.Direction]
	facts := cloudsyncrule.Facts{OnDataset: r.onDataset(local, task.Dataset)}
	if direction == cloudsyncrule.Mirror && facts.OnDataset {
		r.count(ctx, config, local, task.Remote, &facts)
		fmt.Fprintf(r.Log, "The folder has %d files, the remote %d, and %d would be deleted there.\n", facts.Source, facts.Target, facts.Deletions)
	}
	verdict, limit := cloudsyncrule.Decide(direction, facts, task.MaxDelete, task.MaxDeletePercent)
	if verdict != cloudsyncrule.Proceed {
		return verdictExits[verdict]
	}
	var arguments []string
	switch direction {
	case cloudsyncrule.Push:
		arguments = []string{"copy", local, task.Remote}
	case cloudsyncrule.Pull:
		arguments = []string{"copy", "--update", task.Remote, local}
	case cloudsyncrule.Mirror:
		// The count is old when the run starts. rclone counts again and stops at
		// the limit. It deletes last, so a stopped mirror has every new and
		// changed file and keeps the old files that were not reached.
		arguments = []string{"sync", "--delete-after", "--max-delete", strconv.Itoa(limit), local, task.Remote}
	case cloudsyncrule.Undirected:
	}
	arguments = append(arguments, "--stats", "10m", "--stats-one-line", "--stats-log-level", "NOTICE")
	if err := r.rclone(ctx, config, io.Discard, arguments...).Run(); err != nil {
		fmt.Fprintf(r.Log, "rclone: %v\n", err)
		return exitFailed
	}
	return 0
}

// writeConfig decodes the credential into the runtime directory of the unit.
// rclone may write there, but nothing goes back into the vault.
func (r *Runner) writeConfig() (string, error) {
	file, err := os.Open(filepath.Join(r.Credentials, configFileName)) // #nosec G304 -- systemd names the directory
	if err != nil {
		return "", errors.New("the rclone configuration was not passed to the unit")
	}
	defer file.Close()
	encoded, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil || string(encoded) == unconfiguredMarker {
		return "", errors.New("the vault has no rclone configuration")
	}
	if len(encoded) > maxConfigBytes {
		return "", fmt.Errorf("the rclone configuration in the vault is longer than %d bytes", maxConfigBytes)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return "", errors.New("the rclone configuration in the vault is not base64 text")
	}
	path := filepath.Join(r.Runtime, "rclone.conf")
	return path, os.WriteFile(path, decoded, 0o600)
}

// checkFolder requires a directory that no link leads to. It opens one part of
// the path after the other, because RestrictSUIDSGID of the unit refuses openat2.
func checkFolder(shareRoot, folder string) error {
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	directory, err := unix.Open(shareRoot, flags, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", shareRoot, err)
	}
	for part := range strings.SplitSeq(folder, "/") {
		next, err := unix.Openat(directory, part, flags, 0)
		_ = unix.Close(directory)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", shareRoot, folder, err)
		}
		directory = next
	}
	return unix.Close(directory)
}

func (r *Runner) onDataset(path, dataset string) bool {
	mount := backupstatus.ContainingMount(path, backupstatus.ReadMountinfo(r.Mountinfo))
	if mount == nil {
		return false
	}
	backend := storage.Selected()
	source := mount.Source
	if backend == storageplanrule.Btrfs && mount.Filesystem == "btrfs" {
		// Another filesystem can have a subvolume of the same name.
		pool := os.Getenv("NAS_STORAGE_POOL")
		if pool != "" && strings.HasPrefix(mount.Root, "/") && storage.BtrfsDeviceInPool(r.Btrfs, mount.Source, pool) {
			source = pool + strings.TrimRight(mount.Root, "/")
		}
	}
	return cloudsyncrule.OnDataset(true, backend, mount.Filesystem, source, dataset)
}

// count lists both sides. The number of deletions is an upper bound: rclone
// keeps a file that differs from the source only in case on some remotes.
func (r *Runner) count(ctx context.Context, config, local, remote string, facts *cloudsyncrule.Facts) {
	source := map[string]struct{}{}
	if err := r.list(ctx, config, local, func(name string) { source[name] = struct{}{} }); err != nil {
		fmt.Fprintf(r.Log, "Listing the folder: %v\n", err)
		return
	}
	facts.SourceKnown, facts.Source = true, len(source)
	var target []string
	err := r.list(ctx, config, remote, func(name string) { target = append(target, name) })
	var exit *exec.ExitError
	// The folder of the remote does not exist before the first run.
	if errors.As(err, &exit) && exit.ExitCode() == rcloneDirNotFound {
		target, err = nil, nil
	}
	if err != nil {
		fmt.Fprintf(r.Log, "Listing the remote: %v\n", err)
		return
	}
	facts.TargetKnown, facts.Target, facts.Deletions = true, len(target), cloudsyncrule.Missing(target, source)
}

func (r *Runner) list(ctx context.Context, config, location string, add func(string)) error {
	reader, writer := io.Pipe()
	command := r.rclone(ctx, config, writer, "lsjson", "--recursive", "--files-only", "--no-modtime", "--no-mimetype", location)
	exited := make(chan error, 1)
	go func() {
		err := command.Run()
		_ = writer.Close()
		exited <- err
	}()
	decoded := decodeNames(reader, add)
	_, _ = io.Copy(io.Discard, reader)
	if err := <-exited; err != nil {
		return err
	}
	return decoded
}

// decodeNames reads the array that lsjson prints without holding it.
func decodeNames(input io.Reader, add func(string)) error {
	decoder := json.NewDecoder(input)
	if token, err := decoder.Token(); err != nil || token != json.Delim('[') {
		return errors.Join(errors.New("rclone printed no list of files"), err)
	}
	for decoder.More() {
		var file struct{ Path string }
		if err := decoder.Decode(&file); err != nil {
			return err
		}
		if file.Path == "" {
			return errors.New("rclone printed a file without a name")
		}
		add(file.Path)
	}
	_, err := decoder.Token()
	return err
}

func (r *Runner) rclone(ctx context.Context, config string, stdout io.Writer, arguments ...string) *exec.Cmd {
	// CopyParty names an unfinished upload like this. The rule holds on both
	// sides, so such a file is never deleted from the remote.
	arguments = append(arguments, "--config", config, "--ask-password=false", "--exclude", "*.PARTIAL")
	command := exec.CommandContext(ctx, "rclone", arguments...) // #nosec G204 -- the policy is root-owned
	command.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + r.Runtime, "XDG_CACHE_HOME=" + r.Runtime}
	if certificates := os.Getenv("SSL_CERT_FILE"); certificates != "" {
		command.Env = append(command.Env, "SSL_CERT_FILE="+certificates)
	}
	command.Stdout, command.Stderr = stdout, r.Log
	command.Cancel = func() error { return command.Process.Signal(syscall.SIGTERM) }
	command.WaitDelay = stopGracePeriod
	return command
}
