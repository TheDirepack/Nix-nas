package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

type readinessDescriptor struct {
	TimeoutSeconds       int              `json:"timeoutSeconds"`
	IntervalMilliseconds int              `json:"intervalMilliseconds"`
	Probes               []readinessProbe `json:"probes"`
}

type readinessProbe struct {
	Type            string  `json:"type"`
	Unit            string  `json:"unit"`
	Host            *string `json:"host"`
	Port            int     `json:"port"`
	URL             string  `json:"url"`
	Path            string  `json:"path"`
	AcceptStatusMin *int    `json:"acceptStatusMin"`
	AcceptStatusMax *int    `json:"acceptStatusMax"`
}

func (p readinessProbe) statusBounds() (int, int) {
	minimum, maximum := 200, 399
	if p.AcceptStatusMin != nil {
		minimum = *p.AcceptStatusMin
	}
	if p.AcceptStatusMax != nil {
		maximum = *p.AcceptStatusMax
	}
	return minimum, maximum
}

func (p readinessProbe) validate() error {
	switch p.Type {
	case "systemd":
		_, err := syspath.NewUnit(p.Unit)
		return err
	case "tcp":
		if p.Port < 1 || p.Port > 65535 {
			return errors.New("TCP readiness port must be between 1 and 65535")
		}
		if p.Host != nil && (*p.Host == "" || strings.ContainsAny(*p.Host, "\x00\r\n")) {
			return errors.New("invalid TCP readiness host")
		}
	case "http":
		parsed, err := url.Parse(p.URL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
			return errors.New("HTTP readiness probe requires a valid HTTP(S) URL")
		}
		if parsed.User != nil || strings.Contains(p.URL, "#") {
			return errors.New("HTTP readiness URL may not contain credentials or a fragment")
		}
		if port := parsed.Port(); port != "" {
			value, err := strconv.Atoi(port)
			if err != nil || value < 1 || value > 65535 {
				return errors.New("HTTP readiness port must be between 1 and 65535")
			}
		}
		minimum, maximum := p.statusBounds()
		if minimum < 100 || maximum > 599 || minimum > maximum {
			return errors.New("invalid HTTP readiness status range")
		}
	case "path":
		_, err := syspath.NewAbs(p.Path)
		return err
	default:
		return errors.New("unsupported readiness probe type")
	}
	return nil
}

func (p readinessProbe) ready(ctx context.Context, systemctl string, client *http.Client) bool {
	switch p.Type {
	case "systemd":
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()                                                                                 /*@ as context.CancelSpec @*/
		return exec.CommandContext(call, systemctl, "is-active", "--quiet", "--", p.Unit).Run() == nil // #nosec G204 -- systemctl is pinned by Nix; unit is validated
	case "tcp":
		host := "127.0.0.1"
		if p.Host != nil {
			host = *p.Host
		}
		dialer /*@@@*/ := net.Dialer{Timeout: 2 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(p.Port)))
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	case "http":
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
		if err != nil {
			return false
		}
		response, err := client.Do(request) // #nosec G704 -- URL is the configured readiness probe
		if err != nil {
			return false
		}
		_ = response.Body.Close()
		minimum, maximum := p.statusBounds()
		return minimum <= response.StatusCode && response.StatusCode <= maximum
	case "path":
		_, err := os.Stat(p.Path)
		return err == nil
	default:
		return false
	}
}

func waitForPoll(parent context.Context, interval time.Duration) {
	tick, cancel := context.WithTimeout(parent, interval)
	defer cancel()
	<-tick.Done()
}

func (d readinessDescriptor) wait(parent context.Context, systemctl string) error {
	if d.TimeoutSeconds < 1 || d.TimeoutSeconds > 3600 {
		return errors.New("timeoutSeconds must be between 1 and 3600")
	}
	if d.IntervalMilliseconds < 50 || d.IntervalMilliseconds > 60000 {
		return errors.New("intervalMilliseconds must be between 50 and 60000")
	}
	if len(d.Probes) == 0 {
		return errors.New("readiness descriptor requires a non-empty probes array")
	}
	for i, probe := range d.Probes {
		if err := probe.validate(); err != nil {
			return fmt.Errorf("probe %d: %w", i+1, err)
		}
	}

	ctx, cancel := context.WithTimeout(parent, time.Duration(d.TimeoutSeconds)*time.Second)
	defer cancel() /*@ as context.CancelSpec @*/
	interval := time.Duration(d.IntervalMilliseconds) * time.Millisecond
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	for ctx.Err() == nil {
		ready := true
		for _, probe := range d.Probes {
			if ctx.Err() != nil || !probe.ready(ctx, systemctl, client) {
				ready = false
				break
			}
		}
		if ready && ctx.Err() == nil {
			return nil
		}
		waitForPoll(ctx, interval)
	}
	if err := parent.Err(); err != nil {
		return err
	}
	return fmt.Errorf("readiness timed out after %d seconds", d.TimeoutSeconds)
}

func runReadiness(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("nas-v2 readiness", flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("config", "", "path to the generated readiness descriptor")
	systemctl := flags.String("systemctl", "systemctl", "systemctl executable")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(stdout)
			flags.PrintDefaults()
			return 0
		}
		return 2
	}
	if *path == "" || *systemctl == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: nas-v2 readiness --config FILE [--systemctl FILE]")
		return 2
	}
	descriptor /*@@@*/ := &readinessDescriptor{TimeoutSeconds: 60, IntervalMilliseconds: 500}
	err := readDescriptor(*path, &descriptor)
	switch {
	case err != nil:
		err = fmt.Errorf("unable to read readiness descriptor: %w", err)
	case descriptor == nil:
		err = errors.New("readiness descriptor must be an object")
	default:
		err = descriptor.wait(ctx, *systemctl)
	}
	if err != nil {
		fmt.Fprintf(stderr, "nas-v2 readiness: %v\n", err)
		return 2
	}
	return 0
}
