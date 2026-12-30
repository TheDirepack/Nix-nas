// Package cloudsync runs the cloud sync tasks of nas.cloudSync with rclone and
// reports their results. cloudsyncrule decides whether a task may run.
package cloudsync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/backuprule"
	"github.com/TheDirepack/Nix-nas/go/internal/backupstatus"
	"github.com/TheDirepack/Nix-nas/go/internal/cloudsyncrule"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

// Defaults of the command and of nas-doctor.
const (
	DefaultPolicyPath = "/etc/nas-control/cloud-sync.json"
	PolicyEnv         = "NAS_CLOUD_SYNC_POLICY"
)

var directions = map[string]cloudsyncrule.Direction{
	"push": cloudsyncrule.Push, "pull": cloudsyncrule.Pull, "mirror": cloudsyncrule.Mirror,
}

// Task is one entry of nas.cloudSync.tasks.
type Task struct {
	Direction string `json:"direction"`
	// Folder is relative to the share tree.
	Folder string `json:"folder"`
	// Dataset holds the folder; empty for the dataset of the NAS.
	Dataset          string `json:"dataset"`
	Remote           string `json:"remote"`
	MaxDelete        int    `json:"maxDelete"`
	MaxDeletePercent int    `json:"maxDeletePercent"`
	MaxAgeDays       int    `json:"maxAgeDays"`
}

// Policy is the runtime policy that Nix writes. It holds no secret.
type Policy struct {
	SchemaVersion   int             `json:"schemaVersion"`
	ShareRoot       string          `json:"shareRoot"`
	RecordDirectory string          `json:"recordDirectory"`
	Tasks           map[string]Task `json:"tasks"`
}

// LoadPolicy reads the policy. The error wraps fs.ErrNotExist when no task is
// configured, because Nix then writes no policy.
func LoadPolicy(path string) (*Policy, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the policy path is root-selected
	if err != nil {
		return nil, err
	}
	policy := &Policy{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(policy); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: more than one document", path)
	}
	if policy.SchemaVersion != 1 {
		return nil, fmt.Errorf("%s: unsupported schema version", path)
	}
	for _, directory := range []string{policy.ShareRoot, policy.RecordDirectory} {
		if _, err := syspath.NewAbs(directory); err != nil {
			return nil, fmt.Errorf("%s: %q is not a clean absolute path", path, directory)
		}
	}
	for name, task := range policy.Tasks {
		if task.Dataset == "" {
			// Setup chooses it, so the policy of the build does not know it.
			task.Dataset = os.Getenv("NAS_STORAGE_VOLUME")
			policy.Tasks[name] = task
		}
		if err := task.validate(name, policy.ShareRoot); err != nil {
			return nil, fmt.Errorf("%s: task %q: %w", path, name, err)
		}
	}
	return policy, nil
}

func (t Task) validate(name, shareRoot string) error {
	if _, err := syspath.NewName(name); err != nil {
		return err
	}
	if directions[t.Direction] == cloudsyncrule.Undirected {
		return errors.New("the direction must be push, pull or mirror")
	}
	path := t.path(shareRoot)
	if _, err := syspath.NewAbs(path); err != nil || path == shareRoot || !backuprule.Beneath(shareRoot, path) {
		return errors.New("the folder must be below the share tree")
	}
	// A connection string would carry credentials outside the vault.
	remote, _, named := strings.Cut(t.Remote, ":")
	if !named || remote == "" || strings.HasPrefix(remote, "-") || strings.ContainsAny(remote, ",/=\"'") || strings.ContainsAny(t.Remote, "\x00\n") {
		return errors.New("the remote must be NAME:PATH of a remote in the rclone configuration")
	}
	return nil
}

func (t Task) path(shareRoot string) string { return shareRoot + "/" + t.Folder }

// runs is where the results of a task are recorded. A changed destination
// starts without a result.
func (p *Policy) runs(name string) backupstatus.Runs {
	task := p.Tasks[name]
	sum := sha256.Sum256([]byte(strings.Join([]string{"nas-cloud-sync", task.Direction, task.Folder, task.Remote}, "\x00")))
	return backupstatus.Runs{Directory: p.RecordDirectory, Name: name, Destination: hex.EncodeToString(sum[:])}
}

func (t Task) maxAge() time.Duration { return time.Duration(t.MaxAgeDays) * 24 * time.Hour }
