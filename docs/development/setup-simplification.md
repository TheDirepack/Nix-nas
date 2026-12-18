# Setup simplification

Setup is a thin command surface over the Go setup implementation. `nas-setup`
(`go/cmd/nas-setup/`) parses arguments and dispatches commands; validation and
file contracts live in focused packages, so no setup-specific helpers grow
inside the command file. The KeePass commands own runtime secret validation,
private-file installation, and activation, and `nas-setup` delegates the
KeePass steps to them over stdin.

## Ownership

- `go/cmd/nas-setup/`: argument parsing and command dispatch only.
- `go/internal/setupconfig/`: the setup document and secret-input validation.
  `ParseFirstStartRequest` owns the first-start job request contract and
  `ValidateKeePassPasswordStrength` the KeePass database password floor.
- `go/internal/setupkp/`: the KeePass setup helper `nas-setup` delegates over
  stdin — the strength floor, the salted journal verifier, and the
  never-replace database guard.
- `go/internal/secret/`: validated secret types and private runtime file writes.

Do not add a setup daemon, a second mutable desired-state store, or another lock database. Long-running work remains systemd-owned and privileged mutation coordination remains the shared operation lock.

## Current first-start boundary

Cockpit links to the canonical standalone wizard. The API and detached worker
share the Go first-start contract in `go/internal/setupconfig/`; the
`nas-setup first-run --secret-payload-stdin` integration uses it too. The GUI
collects input and displays outcomes; all authorization, plan/device validation,
locking and recovery remain in the installed commands.