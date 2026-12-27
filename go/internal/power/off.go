package power

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/oplock"
	"github.com/TheDirepack/Nix-nas/go/internal/oplockrule"
	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/storageplanrule"
)

const (
	// leastPause is the shortest time that is worth a power-off.
	leastPause = 30 * time.Minute
	retryPause = 5 * time.Minute
)

// Switch turns the NAS off until a time of day.
type Switch struct {
	run storage.Run
	// units are patterns of units that must not run.
	units []string
	pause func(time.Duration)
	now   func() time.Time
	lock  func(fn func() error) error
}

// NewSwitch returns the switch of this host.
func NewSwitch(units []string, run storage.Run) *Switch {
	return &Switch{run: run, units: units, pause: time.Sleep, now: time.Now, lock: func(fn func() error) error {
		return oplock.WithOperation("power-off", []string{oplockrule.Appliance}, oplock.Options{}, func(oplock.ActiveOperation) error { return fn() })
	}}
}

// next is the first time after now with this time of day.
func next(now time.Time, clock time.Time) time.Time {
	at := time.Date(now.Year(), now.Month(), now.Day(), clock.Hour(), clock.Minute(), 0, 0, now.Location())
	if !at.After(now) {
		at = time.Date(now.Year(), now.Month(), now.Day()+1, clock.Hour(), clock.Minute(), 0, 0, now.Location())
	}
	return at
}

// busyError is work that a power-off would break off.
type busyError struct{ reason string }

func (e busyError) Error() string { return e.reason }

// Off turns the NAS off until the clock shows wake, such as 07:00. It waits for
// running work, and leaves the NAS on when that takes too long.
func (s *Switch) Off(wake string) error {
	clock, err := time.Parse("15:04", wake)
	if err != nil {
		return fmt.Errorf("the time to turn on again must look like 07:00: %w", err)
	}
	at := next(s.now(), clock)
	for waiting := "the time is short"; ; s.pause(retryPause) {
		if at.Sub(s.now()) < leastPause {
			log.Printf("The NAS stays on: %s, and it should be on again at %s", waiting, wake)
			return nil
		}
		err := s.lock(func() error { return s.off(at) })
		var held *oplock.OperationBusyError
		var busy busyError
		if !errors.As(err, &held) && !errors.As(err, &busy) {
			return err
		}
		if waiting != err.Error() {
			waiting = err.Error()
			log.Printf("Not turning off yet: %s", waiting)
		}
	}
}

func (s *Switch) command(argv ...string) (string, error) {
	result, err := s.run(argv...)
	if err == nil && result.Code != 0 {
		err = fmt.Errorf("%s: exit status %d: %s", argv[0], result.Code, strings.TrimSpace(result.Stderr))
	}
	return strings.TrimSpace(result.Stdout), err
}

func (s *Switch) off(at time.Time) error {
	if len(s.units) != 0 {
		running, err := s.command(append([]string{"systemctl", "list-units", "--plain", "--no-legend",
			"--state=active,activating,deactivating,reloading", "--"}, s.units...)...)
		if err != nil {
			return err
		}
		if running != "" {
			return busyError{strings.Fields(running)[0] + " runs"}
		}
	}
	work, err := storage.Open(storageplanrule.ZFS, s.run).Work()
	if err != nil {
		return err
	}
	if work != "" {
		return busyError{work}
	}
	// Without the alarm nobody would turn the NAS on again.
	if _, err := s.command("rtcwake", "--mode", "no", "--time", strconv.FormatInt(at.Unix(), 10)); err != nil {
		return fmt.Errorf("the NAS stays on, because its clock cannot turn it on again: %w", err)
	}
	log.Printf("Turning off until %s", at.Format("2006-01-02 15:04"))
	_, err = s.command("systemctl", "poweroff", "--no-block")
	return err
}
