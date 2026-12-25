# Testing

## Proof first, then tests, then fuzzing

Use the strongest method that fits, and only that one:

1. **Gobra** for a pure rule with an exact contract: path, name and quoting rules, authorization decisions, state transitions. A proved rule needs no table of accepted and rejected values and no fuzz target, because the contract covers every input.
2. **A test** for what a proof cannot see: the caller passes the right values, a file or process operation has the right effect, another tool reads the output as intended.
3. **A fuzz target** only for unproved code that decodes untrusted bytes, such as the reader of the desired-state YAML. Remove the target when the decoder is proved.

Do not add a test that searches source, Nix or workflow text for a string that is already there. It fails on harmless edits and passes on real defects. A text check is justified only for a security boundary that no evaluation, proof or installed test covers.

Test what this repository owns. Authentik, Cockpit and other upstream programs are not scanned, fuzzed or tested.

Say which checks ran. Do not claim a Nix, VM, browser, ZFS or hardware result that nobody produced.

## Local checks

```bash
./scripts/preflight.sh                      # everything that the installed tools allow
./scripts/run-unit-tests.py --quiet         # Python tests, one process per file
./scripts/run-unit-tests.py --pattern 'test_v2_*.py'
node --test tests/js/*.test.mjs
go -C go test ./...
```

`nix develop .#test` provides the pinned tools, and `.#qemu-test` those of the VM scripts. [The CI page](../../.github/CI_CACHE_POLICY.md) lists the jobs; `scripts/ci-qualification.sh` holds their commands.

### Go

- `scripts/go-check.sh`: formatting, vet, Staticcheck, gosec, exhaustive switches and unit tests. `--static-only` leaves out the tests.
- `scripts/go-coverage.py`: a floor for the statement coverage of each package, over the unit tests and the Python black-box tests. The `*rule` packages have none: Gobra proves them for every input, so do not write a test only to reach a line there. The proof job and its negative controls are their check.
- `scripts/go-fuzz-check.sh`: every `Fuzz*` target for `NAS_GO_FUZZTIME` (15 seconds). Run longer searches by hand:

  ```bash
  go -C go test ./internal/appspec -run '^$' -fuzz '^FuzzDesiredDocument$' -fuzztime 10m
  ```

`go/cmd/nas-v2/appliance_test.go` projects one appliance with every runtime and compares all published files with `testdata/appliance/published.golden`. Add a feature to that fixture instead of a new test, regenerate the file with `NAS_V2_UPDATE_GOLDEN=1`, and review the difference. Where the real `systemd-analyze`, Quadlet generator and Caddy are installed, they validate the same files.

### Gobra verification

```bash
./scripts/gobra-check.sh internal/hardening                    # prove one package
./scripts/gobra-check.sh --check-negative internal/hardening   # and its negative controls
./scripts/gobra-check.sh --list-shard 0/6                      # what a CI shard does
```

The script uses a native `gobra` or runs the pinned image with Podman or Docker, without network and with read-only source. `NAS_GOBRA_RUNTIME` selects `native`, `podman` or `docker`.

A package takes part when it has a `gobra.json`; CI needs no other line. Its controls are in `scripts/gobra-controls/PACKAGE.sh`: each `check_mutation` breaks one security property and must fail with exactly the expected error. `scripts/gobra-controls/required` names the functions that may not lose their last control; add a line for a new critical contract. Nearly all the time of a small proof is the start of the verifier and reading the package, so one run checks all controls of a package together: `gobra-units.py` adds each mutated function to a copy of the package under a name of its own. A control that this run does not settle verifies its function alone, and then the whole package. With `NAS_GOBRA_MUTATION_SCOPE=package`, as every night, each control verifies the whole package.

CI proves a unit again only when something changed that the verifier reads: the package, the contracts of what it imports, the stubs that it uses, its job, or its controls. The body of an imported function is no input, except for a `pure` function. To keep proofs cheap:

- Put a pure rule in a `*rule` package that imports little. Every contract that it imports is read again for each proof.
- Keep the contract of a widely imported package (`syspath`, `secret`, `inputrule`) stable and small; changing a body there costs one package, changing a contract costs all that import it.
- Set `only_files_with_header` when only some files of a package are proved, and mark those with `// +gobra`.
- Write a control that breaks one function. A change of a constant or a type needs a run of its own.

One run may take `NAS_GOBRA_TIMEOUT` seconds (900), and a control of one function 300. A run that does not finish gets one more attempt, because the verifier sometimes hangs at its start. `assert_timeout` in `go/gobra-mod.json` limits a single solver query to 10 seconds; a query that times out counts as unproved. [The register](gobra-requirements.md) lists what is proved, what is trusted, and the rules for changing a verified package.

### Frontend

Git holds only the sources and the lock files of the two bundles. Nix builds the bundles of the appliance (`mkFrontendBundle` in `modules/nas/internal/documentation-tools.nix`). For the browser tests, build them here:

```bash
npm --prefix cockpit ci && npm --prefix cockpit run build
npm --prefix setup/first-start-wizard ci && npm --prefix setup/first-start-wizard run build
```

The browser tests in `cockpit/e2e` run the exact bundle against a mocked backend in Chromium, Firefox and WebKit, on desktop and mobile sizes. They check behaviour, inert rendering of hostile text, keyboard use, layout and accessibility with axe:

```bash
npm --prefix cockpit exec -- playwright install chromium firefox webkit
npm --prefix cockpit run test:browser
```

Use a browser only when the property needs one. Check status codes, headers and redirects with curl, as `tests/vm/guest-test.sh` does.

### Nix configuration

`scripts/nix-config-matrix.sh` evaluates the appliance and every reusable profile. It also requires that each configuration in `tests/nixos/invalid/` fails with its own assertion, and that those in `tests/nixos/valid/` evaluate. `valid/security-boundaries.nix` asserts security properties of the evaluated appliance.

The same run checks the unit graph of each configuration with `tests/nixos/unit-graph.nix`: ordering cycles, the requirements of the essential units, conditions that would hide a fault, and units that would start a seeded application. `unit-graph-eval.nix` proves that each of these rules can fail.

## VM tests

[QEMU and installer tests](vm-testing.md) describes the VMs. Two jobs share the work, so no step runs twice:

- **`nas-vm`**: the units before secrets exist; setup of an encrypted dataset through the setup API; interrupted dataset creation; the export of the recovery key; locking and unlocking; and hostile values in the KeePass database.
- **the installer**: a real installation; setup in the browser without encryption; the guest suite `tests/vm/guest-test.sh`; a reboot; a configuration that must be refused; a switch and a rollback; a second reboot; and the browser tests against the installed system.

`tests/vm/timeout-budget.json` is the only place for time limits. Add a phase or a wait there.

A failed browser run leaves its report, traces, serial console and `guest-diagnostics.log` in `NAS_FINAL_VM_EVIDENCE_DIR`. Traces and journals can contain credentials; read them before you pass them on.

The fixture application `vm-oci-persist` lives through locking, reboots and system generations. The tests check its data, credentials, limits and isolation, and that a rejected new version leaves the old one running. `vm-link-caller` uses a connection to `vm-link-tool`; `vm-link-other` and the reverse direction are refused, and so is the caller after the connection is gone.

The fixture `vm-oci-probe` in `guest-test.sh` covers what can go wrong with the data of an application: a container killed during WAL writes, a missing and an empty credential, a backup of the live database that another image wrote, a restore killed after its copy, and a failed update. A killed container is a crash of processes. No test cuts the power.

## Hardware

[External validation](external-validation.md) has the drills that need real disks, a second machine or a real backup target.
