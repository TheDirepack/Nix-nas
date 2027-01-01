// Command nas-alert sends an alert of the NAS to ntfy, and measures the NAS each minute.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/TheDirepack/Nix-nas/go/internal/alert"
	"github.com/TheDirepack/Nix-nas/go/internal/monitor"
)

const usage = `usage: nas-alert TITLE [TEXT]
       nas-alert --unit-failed UNIT
       nas-alert --test    send a test alert and wait for ntfy
       nas-alert --watch   measure the NAS, look for problems and deliver what waits`

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stderr)) }

func run(args []string, env func(string) string, stderr io.Writer) int {
	sender := alert.NewSender(env("NAS_ALERT_QUEUE"), env("NAS_ALERT_SECRETS"), env("NAS_ALERT_NTFY_URL"))
	sender.Stderr = stderr
	host := env("NAS_ALERT_HOST")
	mode, value := "", ""
	if len(args) > 0 {
		mode = args[0]
	}
	if len(args) > 1 {
		value = args[1]
	}
	message := alert.Message{Title: mode, Text: value, Priority: alert.High}
	var err error
	switch {
	case mode == "" || len(args) > 2 || (mode == "--unit-failed") != (len(args) == 2) && mode[0] == '-':
		fmt.Fprintln(stderr, usage)
		return 2
	case mode == "--test":
		err = sender.Post(alert.Message{Title: "Test alert", Text: "Alerts of " + host + " reach this device.", Priority: alert.High})
	case mode == "--watch":
		err = watch(sender, env)
	case mode == "--unit-failed":
		message.Title = "NAS health check failed: " + value
		if len(message.Title) > 200 {
			message.Title = message.Title[:200]
		}
		message.Text = fmt.Sprintf("The systemd unit %s failed on %s. Review it in Cockpit or with journalctl -u %s.", value, host, value)
		return send(sender, message, stderr)
	case mode[0] == '-':
		fmt.Fprintln(stderr, usage)
		return 2
	default:
		if message.Text == "" {
			message.Text = "See journalctl on " + host + "."
		}
		return send(sender, message, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, "nas-alert:", err)
		return 1
	}
	return 0
}

// send succeeds as soon as the alert is stored: what the caller does next must not
// depend on ntfy.
func send(sender *alert.Sender, message alert.Message, stderr io.Writer) int {
	if err := sender.Add(message); err != nil {
		fmt.Fprintln(stderr, "nas-alert:", err)
		if errors.Is(err, alert.ErrTitle) {
			return 2
		}
		return 1
	}
	if err := sender.Flush(); err != nil {
		fmt.Fprintln(stderr, "nas-alert: the alert waits:", err)
	}
	return 0
}

func watch(sender *alert.Sender, env func(string) string) error {
	var settings monitor.Settings
	raw, err := os.ReadFile(env("NAS_ALERT_SETTINGS")) // #nosec G304 G703 -- a file of the unit
	if err == nil {
		err = json.Unmarshal(raw, &settings)
	}
	if err == nil {
		err = monitor.Watch(monitor.NewHost(), settings, sender)
	}
	return errors.Join(err, sender.Flush())
}
