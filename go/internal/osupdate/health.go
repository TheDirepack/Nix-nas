package osupdate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/TheDirepack/Nix-nas/go/internal/storage"
	"github.com/TheDirepack/Nix-nas/go/internal/syspath"
)

const (
	protectedTarget = "nas-protected-services.target"
	reconcileUnit   = "nas-managed-services-reconcile.service"
	copypartyUnit   = "copyparty.service"
	requestTimeout  = 10 * time.Second
	probeTimeout    = time.Minute
)

// essentialUnits must run while the NAS is unlocked.
var essentialUnits = []string{
	"postgresql.service", "authentik-worker.service", "authentik.service", "nas-cockpit-sso.socket",
	"nas-cockpit-sso.service", "nas-cockpit-gate.service", "caddy.service",
}

// unitState is the word that systemd has for the state of a unit.
func (u *updater) unitState(unit string) string {
	state, _ := u.ask("systemctl", "is-active", "--", unit)
	if state == "" {
		return "unknown"
	}
	return state
}

func (u *updater) unitActive(unit string) bool { return u.unitState(unit) == "active" }

func busyState(state string) bool {
	switch state {
	case "active", "activating", "deactivating", "reloading":
		return true
	}
	return false
}

// applyUnits are the units of an apply in the order in which one hands over to
// the next: a failed one is rolled back, and the rollback or an edit writes the
// marker of the next one.
var applyUnits = []string{
	reconcileUnit, "nas-v2-apply-failed.service", "nas-v2-apply-rollback-*.service",
	"nas-managed-services-source-dirty.service", "nas-managed-services-dirty.service",
}

// settled refuses while a reconcile can still stop units or replace the list
// of the applications that must run. It looks in the order of the handover, so
// that none can slip past it.
func (u *updater) settled() error {
	busy := slices.ContainsFunc(applyUnits, u.unitBusy)
	_, err := os.Lstat(u.v2Pending)
	if !busy && errors.Is(err, fs.ErrNotExist) && !u.unitBusy(reconcileUnit) {
		return nil
	}
	return errors.New("Managed Services reconciliation is pending or running; retry after it settles, or inspect " + reconcileUnit + ".")
}

// unitBusy takes a pattern too, for which systemd answers with a line per unit.
func (u *updater) unitBusy(unit string) bool {
	return slices.ContainsFunc(strings.Fields(u.unitState(unit)), busyState)
}

type expectedUnit struct {
	name string
	// gate is a oneshot unit that is inactive once it passed.
	gate bool
}

// expectedUnits reads the units that Managed Services last committed to start.
func (u *updater) expectedUnits() ([]expectedUnit, error) {
	invalid := func(reason any) error {
		return fmt.Errorf("Managed Services V2 start state at %s is invalid: %v", u.v2State, reason)
	}
	raw, err := os.ReadFile(u.v2State)
	if err != nil {
		return nil, fmt.Errorf("Managed Services V2 start state is unavailable at %s; refusing to guess which applications must run.", u.v2State)
	}
	var state struct {
		SchemaVersion  int       `json:"schemaVersion"`
		StartUnits     *[]string `json:"startUnits"`
		ReadinessUnits []string  `json:"readinessUnits"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, invalid(err)
	}
	if state.SchemaVersion != 1 || state.StartUnits == nil {
		return nil, invalid("it needs schemaVersion 1 and startUnits")
	}
	gates := map[string]bool{}
	for _, name := range state.ReadinessUnits {
		gates[name] = true
	}
	units := make([]expectedUnit, 0, len(*state.StartUnits))
	for _, name := range *state.StartUnits {
		units = append(units, expectedUnit{name, gates[name]})
	}
	for _, name := range append(state.ReadinessUnits, *state.StartUnits...) {
		if _, err := syspath.NewUnit(name); err != nil {
			return nil, invalid(err)
		}
	}
	return units, nil
}

// observe sorts the expected units into those that failed and those that are
// not where they must be yet.
func (u *updater) observe(units []expectedUnit) (failed, waiting []expectedUnit, states map[string]string) {
	states = map[string]string{}
	for _, unit := range units {
		state := u.unitState(unit.name)
		states[unit.name] = state
		switch {
		case state == "active", unit.gate && state == "inactive":
		case state == "failed":
			failed = append(failed, unit)
		default:
			waiting = append(waiting, unit)
		}
	}
	return failed, waiting, states
}

func unitNames(units []expectedUnit) string {
	names := make([]string, len(units))
	for i, unit := range units {
		names[i] = unit.name
	}
	return strings.Join(names, " ")
}

// recordBroken notes the applications that are down before the update. They
// say nothing about a candidate, so the later checks leave them out.
func (u *updater) recordBroken() error {
	units, err := u.expectedUnits()
	if err != nil {
		return err
	}
	failed, waiting, _ := u.observe(units)
	u.broken = map[string]bool{}
	down := append(failed, waiting...)
	for _, unit := range down {
		u.broken[unit.name] = true
	}
	if len(down) > 0 {
		u.warn("WARNING: these application units are already down and are not checked after the update: %s", unitNames(down))
	}
	return nil
}

// checkUnits waits until every expected unit runs and every gate passed. Units
// that a reconcile started may still be activating.
func (u *updater) checkUnits() error {
	deadline := time.Now().Add(u.settle)
	for {
		err := u.settled()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return err
		}
		if err := u.pause(); err != nil {
			return err
		}
	}
	listed, err := u.expectedUnits()
	if err != nil {
		return err
	}
	units := []expectedUnit{}
	copyparty := false
	for _, unit := range listed {
		if !u.broken[unit.name] {
			units = append(units, unit)
			copyparty = copyparty || unit.name == copypartyUnit
		}
	}
	for {
		failed, waiting, states := u.observe(units)
		if len(failed) > 0 {
			return errors.New("Managed Services V2 units failed: " + unitNames(failed))
		}
		if len(waiting) == 0 {
			break
		}
		if time.Now().After(deadline) {
			names := []string{}
			for _, unit := range waiting {
				names = append(names, unit.name+" ("+states[unit.name]+")")
			}
			return fmt.Errorf("Managed Services V2 units did not become active within %s: %s", u.settle, strings.Join(names, " "))
		}
		if err := u.pause(); err != nil {
			return err
		}
		units = waiting
	}
	if copyparty {
		if err := u.request(unixClient(u.copypartySocket), "http://localhost/shares/", http.StatusBadRequest); err != nil {
			return fmt.Errorf("CopyParty did not answer on its Unix listener: %w", err)
		}
	}
	return nil
}

func unixClient(socket string) *http.Client {
	return client(&http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}})
}

func client(transport *http.Transport) *http.Client {
	transport.DisableKeepAlives = true
	return &http.Client{
		Transport:     transport,
		Timeout:       requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// request requires an answer with a status below limit.
func (u *updater) request(client *http.Client, address string, limit int) error {
	request, err := http.NewRequestWithContext(u.ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	if response.StatusCode >= limit {
		return fmt.Errorf("%s returned HTTP %d", address, response.StatusCode)
	}
	return nil
}

func (u *updater) managementRoute() error {
	raw, err := os.ReadFile(u.caddyCA)
	if err != nil {
		return fmt.Errorf("The CA certificate of Caddy is unavailable: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return errors.New("The CA certificate of Caddy is invalid at " + u.caddyCA)
	}
	https := client(&http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", u.management)
		},
	})
	// A page that needs a sign-in still proves that the route works.
	if err := u.request(https, "https://"+u.lanHost+"/", http.StatusInternalServerError); err != nil {
		return fmt.Errorf("Caddy management route: %w", err)
	}
	return nil
}

// checkPools lets a degraded pool pass with a warning: it still serves data and
// may wait days for a new disk. In any other state the pool can lose what the
// update writes.
func (u *updater) checkPools() error {
	pools, err := u.storage().Pools()
	if err != nil {
		return err
	}
	if u.protected && len(pools) == 0 {
		return errors.New("No ZFS pool is imported.")
	}
	unusable := []string{}
	for _, pool := range pools {
		switch pool.Condition {
		case storage.Online:
		case storage.Degraded:
			u.warn("WARNING: ZFS pool %s is degraded; replace the failed disk.", pool.Name)
		case storage.Unusable:
			unusable = append(unusable, fmt.Sprintf("ZFS pool %s is %s.", pool.Name, pool.State))
		}
	}
	if len(unusable) > 0 {
		return errors.New(strings.Join(unusable, " "))
	}
	return u.storage().ListVolumes()
}

func (u *updater) storage() storage.Backend {
	return storage.Open(u.storageBackend, func(argv ...string) (storage.Result, error) {
		out, err := u.output(argv[0], argv[1:]...)
		return storage.Result{Stdout: out}, err
	})
}

func (u *updater) checkInterfaces() error {
	usable := 0
	for _, name := range u.trustedInterfaces {
		if addresses, _ := u.ask("ip", "-o", "address", "show", "dev", name, "scope", "global"); addresses == "" {
			u.warn("Trusted interface %s has no global address; it is not in use", name)
			continue
		}
		if routes, _ := u.ask("ip", "route", "show", "dev", name); routes == "" {
			return fmt.Errorf("Trusted interface %s has no route", name)
		}
		if u.firewall {
			zone, err := u.output("firewall-cmd", "--get-zone-of-interface="+name)
			if err != nil {
				return err
			}
			if zone != u.firewallZone {
				return fmt.Errorf("Trusted interface %s is in %s instead of %s", name, zone, u.firewallZone)
			}
		}
		usable++
	}
	if len(u.trustedInterfaces) > 0 && usable == 0 {
		return errors.New("No trusted interface has a global address")
	}
	return nil
}

// listening reports whether a TCP listener has the port on any address.
func (u *updater) listening(port string) bool {
	sockets, _ := u.ask("ss", "-ltnH")
	for line := range strings.Lines(sockets) {
		if fields := strings.Fields(line); len(fields) > 3 && strings.HasSuffix(fields[3], ":"+port) {
			return true
		}
	}
	return false
}

// checkHealth decides whether the running system is good enough to keep.
func (u *updater) checkHealth() error {
	if !u.unitActive("sshd.service") {
		return errors.New("sshd is not active")
	}
	if err := u.checkPools(); err != nil {
		return err
	}
	if err := u.checkInterfaces(); err != nil {
		return err
	}
	if !u.listening("22") {
		return errors.New("sshd is not listening")
	}
	if !u.protected {
		return nil
	}
	for _, unit := range essentialUnits {
		if !u.unitActive(unit) {
			return errors.New(unit + " is not active")
		}
	}
	if err := u.checkUnits(); err != nil {
		return err
	}
	if !u.listening("443") {
		return errors.New("Caddy is not listening on 443")
	}
	if err := u.request(client(&http.Transport{}), u.authentikReady, http.StatusBadRequest); err != nil {
		return fmt.Errorf("Authentik is not ready: %w", err)
	}
	if err := u.request(unixClient(u.cockpitSocket), "http://localhost/cockpit/", http.StatusBadRequest); err != nil {
		return fmt.Errorf("Cockpit did not answer on its Unix listener: %w", err)
	}
	return u.managementRoute()
}

// probeCommand validates the probe of nas.update.externalProbeCommand.
func probeCommand(raw string) ([]string, error) {
	if !json.Valid([]byte(raw)) {
		return nil, errors.New("external probe command must be valid JSON")
	}
	var argv []string
	if err := json.Unmarshal([]byte(raw), &argv); err != nil || len(argv) == 0 {
		return nil, errors.New("external probe command must be a nonempty JSON string array")
	}
	for _, argument := range argv {
		switch {
		case argument == "":
			return nil, errors.New("external probe command must be a nonempty JSON string array")
		case strings.ContainsRune(argument, 0):
			return nil, errors.New("external probe argument contains NUL")
		// The decoder puts this rune in place of an escape that is no character.
		case strings.ContainsRune(argument, '\uFFFD'):
			return nil, errors.New("external probe argument must be UTF-8 encodable")
		}
	}
	info, err := os.Stat(argv[0])
	if !filepath.IsAbs(argv[0]) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return nil, errors.New("External management probe executable is not an absolute executable file: " + argv[0])
	}
	return argv, nil
}

// externalProbe asks another machine whether it reaches this NAS. With
// launch false it only checks that the probe could run.
func (u *updater) externalProbe(launch bool) error {
	if u.probe == "" {
		if !u.opts.localHealthOnly {
			if !launch {
				return nil
			}
			return u.askAdministrator()
		}
		u.warn("WARNING: persisting after local-only management checks by explicit override.")
		return nil
	}
	argv, err := probeCommand(u.probe)
	if err != nil || !launch {
		return err
	}
	ctx, cancel := context.WithTimeout(u.ctx, probeTimeout)
	defer cancel()
	cmd := u.command(ctx, argv[0], argv[1:]...)
	err = cmd.Run()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &exitError{124, fmt.Sprintf("The external management probe did not end within %s", probeTimeout)}
	}
	return u.finish(cmd, err)
}
