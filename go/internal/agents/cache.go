package agents

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
)

// PolicyCache checks the opened settings file on every read. Atomic replacement
// changes the inode, and ctime catches in-place edits even if mtime is restored.
type PolicyCache struct {
	mu     sync.Mutex
	stamp  policyStamp
	policy Policy
}

type policyStamp struct {
	device, inode uint64
	size          int64
	changed       syscall.Timespec
	modified      syscall.Timespec
}

func (cache *PolicyCache) Read(path string) (Policy, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()

	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- configured settings file
	if errors.Is(err, os.ErrNotExist) {
		cache.policy = Policy{}
		return Policy{SchemaVersion: 1, Agents: map[string]Agent{}}, nil
	}
	if err != nil {
		return Policy{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Policy{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxDocument {
		return Policy{}, fmt.Errorf("agent settings must be a regular file of at most %d bytes", maxDocument)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return Policy{}, errors.New("agent settings file has no stat information")
	}
	stamp := policyStamp{uint64(stat.Dev), stat.Ino, stat.Size, stat.Ctim, stat.Mtim}
	if cache.policy.Agents != nil && cache.stamp == stamp {
		return cache.policy, nil
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxDocument+1))
	if err != nil {
		return Policy{}, err
	}
	policy, err := Parse(raw)
	if err == nil {
		cache.stamp, cache.policy = stamp, policy
	}
	return policy, err
}
