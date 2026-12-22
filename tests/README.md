# Test layout

The host is never NixOS, so runtime qualification remains VM-first. Host-side and
Nix development-shell tests are useful for fast feedback, but they do not replace
native NixOS, installer, systemd, ZFS, or browser qualification.

## Where tests run

- Host/source: syntax, lint, structure, security contracts, and source-only behavior.
- Nix test shell: Python unit and black-box tests.
- Native NixOS VM: installed services, systemd, storage, authorization, and guest behavior.
- Installer VM: official-ISO install/reinstall/reboot/rollback qualification.
- Browser/runtime jobs: Playwright, installed-browser checks, and ZAP where appropriate.

For local source iteration:

```bash
nix develop .#test -c ./scripts/run-unit-tests.py --jobs 4
```

A green source run does not replace a green VM or installer run.

## Important test groups

- `test_*.py` — fast unit, transaction, negative-path, protocol, and contract tests.
- `test_adversarial_security.py` — explicit regressions for known hostile input classes.
- `test_service_caddy_validate.py` — generated Caddy configuration validated with real Caddy when available.
- `bats/` — fault injection around secret-tree transactions.
- `browser/authz.py` — installed-system browser authorization and responsive-layout checks.
- `cockpit/e2e/` — Playwright browser behavior, XSS, layout, and accessibility tests.
- `nixos/` — native NixOS test-driver scenarios.
- `vm/` — official-ISO installation, guest-side adversarial checks, and encrypted-storage lifecycle validation.

## Matrix harness

Use `./scripts/test-matrix.py list` to see which verification tiers are available
on the current machine. `./scripts/test-matrix.py fast` runs source and security
tiers with bounded subprocesses; `./scripts/test-matrix.py fuzz` runs the
Go fuzz targets. `all --require-all` additionally requires
Nix configuration, browser, native-QEMU, and installer tiers. JSON evidence can
be retained with `--report`.

For a non-NixOS host that needs the whole source and appliance suite in one
isolated guest, use the persistent QEMU wrappers:

```bash
./scripts/vm-start.sh   # install the standard NixOS ISO once, then boot it
./scripts/vm-pytest.sh  # refresh this worktree in the guest and run everything
./scripts/vm-stop.sh    # stop the VM but keep its installed disk
./scripts/vm-reset.sh   # delete the VM disk; the next start reinstalls it
```

The VM uses QEMU user-mode networking and never needs a host bridge, tap
device, or physical NIC. Runtime disks and logs stay outside the worktree.

## Security testing

`scripts/run-security-tests.py` runs the project scanner, Python adversarial tests,
JavaScript security tests, and browser-security-spec syntax as one bounded tier.
`scripts/security-static-scan.py` is the offline project-specific guard for
shell/code execution, dynamic SQL, unsafe deserialization/temp/archive patterns,
and dangerous DOM/JavaScript sinks. CI additionally runs Semgrep, Bandit, and npm
audit. Dynamic web checks use Playwright/axe and ZAP only where those tools match
the target surface.

Automated security scans are regression barriers, not proof that the appliance is
vulnerability-free. Release qualification still requires the QEMU, installer,
and hardware/network drills described in the development documentation.

## Writing tests

Decide between a proof, a test and a fuzz target with
[the testing guide](../docs/development/testing.md#2-proof-first-then-tests-then-fuzzing).
Call the code and assert on its result. Do not search source text for strings.
