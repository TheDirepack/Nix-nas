package nasstate

import (
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/nascommon"
)

type commandRunner func(argv []string, timeout time.Duration) (nascommon.CommandResult, error)

func (m *Manager) defaultRunner(argv []string, timeout time.Duration) (nascommon.CommandResult, error) {
	return nascommon.RunCommand(argv, nascommon.RunOptions{Timeout: timeout, MaxOutputBytes: int(m.cfg.CommandOutputLimit)})
}

// run executes argv with the manager's runner; a timeout becomes a StateError.
func (m *Manager) run(argv []string, timeout time.Duration) (nascommon.CommandResult, error) {
	result, err := m.runner(argv, timeout)
	if err != nil {
		return result, causedErrorf(err, "Unable to run command %s: %v", argv[0], err)
	}
	if result.ReturnCode == 124 && result.Stderr == "Command timed out" {
		return result, stateErrorf("Command timed out: %s", argv[0])
	}
	return result, nil
}
