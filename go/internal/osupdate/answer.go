package osupdate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/statefile"
)

// question says that an update waits for an administrator.
type question struct {
	Candidate string    `json:"candidate"`
	Until     time.Time `json:"until"`
}

func (u *updater) questionPath() string { return filepath.Join(u.runtime, "question.json") }
func (u *updater) answerPath() string   { return filepath.Join(u.runtime, "keep") }

func (u *updater) question() (asked question, err error) {
	raw, err := os.ReadFile(u.questionPath())
	if err == nil {
		err = json.Unmarshal(raw, &asked)
	}
	if err == nil && !time.Now().Before(asked.Until) {
		err = errors.New("the time for an answer is over")
	}
	return asked, err
}

// keep answers the running update.
func (u *updater) keep() error {
	asked, err := u.question()
	if err != nil {
		return errors.New("No update waits for an answer.")
	}
	return statefile.WritePrivate(u.answerPath(), []byte(asked.Candidate))
}

// askAdministrator is the check from outside without a probe: who answers
// reached the new system over the network. One answer is enough for an update.
func (u *updater) askAdministrator() error {
	if u.kept {
		return nil
	}
	if err := statefile.Remove(u.answerPath()); err != nil {
		return err
	}
	asked := question{Candidate: resolve(u.CurrentSystem), Until: time.Now().Add(u.answer)}
	if err := statefile.WriteJSON(u.questionPath(), asked, 0o600); err != nil {
		return err
	}
	defer os.Remove(u.questionPath())
	u.say("The new system runs. Open Cockpit from another device and select \"Keep the new version\" on the Source & updates page, or run nas-update --keep over SSH. Without an answer by %s the previous system returns.",
		asked.Until.Format("15:04:05"))
	ctx, cancel := context.WithDeadline(u.ctx, asked.Until)
	defer cancel()
	for {
		if raw, err := os.ReadFile(u.answerPath()); err == nil && string(raw) == asked.Candidate {
			u.kept = true
			return nil
		}
		select {
		case <-ctx.Done():
			if u.ctx.Err() != nil {
				return context.Cause(u.ctx)
			}
			return fmt.Errorf("Nobody confirmed within %s that the new system is reachable", u.answer)
		case <-time.After(u.poll):
		}
	}
}
