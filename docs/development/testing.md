# Testing

## Proof first, then tests, then fuzzing

Use the strongest method that fits, and only that one:

1. **Gobra** for a pure rule with an exact contract: path, name and quoting rules, authorization decisions, state transitions. A proved rule needs no table of accepted and rejected values and no fuzz target, because the contract covers every input.
2. **A test** for what a proof cannot see: the caller passes the right values, a file or process operation has the right effect, another tool reads the output as intended.
3. **A fuzz target** only for unproved code that decodes untrusted bytes, such as the reader of the desired-state YAML. Remove the target when the decoder is proved.

Do not add a test that searches source, Nix or workflow text for a string that is already there. It fails on harmless edits and passes on real defects. A text check is justified only for a security boundary that no evaluation, proof or installed test covers.

Test what this repository owns. Authentik, Cockpit and other upstream programs are not scanned, fuzzed or tested.

Say which checks ran. Do not claim a Nix, VM, browser, storage, or hardware result that was not actually produced.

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
- `scripts/go-coverage.py`: a floor for the statement coverage of each package, over the unit tests and the Python black-box tests. The `*rule` packages have none: Gobra proves them for every input, so do not write a test only to reach a line there. The proof is their check.
- `scripts/go-fuzz-check.sh`: every `Fuzz*` target for `NAS_GO_FUZZTIME` (15 seconds). Run longer searches by hand:

  ```bash
  go -C go test ./internal/appspec -run '^$' -fuzz '^FuzzDesiredDocument$' -fuzztime 10m
  ```

`go/cmd/nas-v2/appliance_test.go` projects one appliance with every runtime and compares all published files with `testdata/appliance/published.golden`. Add a feature to that fixture instead of a new test, regenerate the file with `NAS_V2_UPDATE_GOLDEN=1`, and review the difference. Where the real `systemd-analyze`, Quadlet generator and Caddy are installed, they validate the same files.

### Gobra verification

```bash
./scripts/gobra-check.sh internal/hardening   # prove one package
./scripts/gobra-check.sh --list-shard 0/4     # what a CI shard proves
```

The script uses a native `gobra` or runs the pinned image with Podman or Docker, without network and with read-only source. `NAS_GOBRA_RUNTIME` selects `native`, `podman` or `docker`.

A package takes part when it has a `gobra.json`; CI needs no other line. A proof holds for every input, so there is no test of the proof itself: do not break the code on purpose to see whether the verifier notices. What a proof cannot tell is whether its contract says the right thing. Review the contract like code: it must state the rule of the register, and the caller must use what it guarantees.

CI proves a package again only when something changed that the verifier reads: the package, the contracts of what it imports, the stubs that it uses, or its job. The body of an imported function is no input, except for a `pure` function. To keep proofs cheap:

- Put a pure rule in a `*rule` package that imports little. Every contract that it imports is read again for each proof.
- Keep the contract of a widely imported package (`syspath`, `secret`, `inputrule`) stable and small; changing a body there costs one package, changing a contract costs all that import it.
- Set `only_files_with_header` when only some files of a package are proved, and mark those with `// +gobra`.

One run may take `NAS_GOBRA_TIMEOUT` seconds (900). A run that does not finish gets one more attempt, because the verifier sometimes hangs at its start. `assert_timeout` in `go/gobra-mod.json` limits a single solver query to 10 seconds; a query that times out counts as unproved. [The register](gobra-requirements.md) lists what is proved, what is trusted, and the rules for changing a verified package.

### Frontend

Git holds only the sources and the lock files of the two bundles. Nix builds the bundles of the appliance (`mkFrontendBundle` in `modules/nas/internal/documentation-tools.nix`). For the browser tests, build them here:

```bash
npm --prefix cockpit ci && npm --prefix cockpit run build
npm --prefix setup/first-start-wizard ci && npm --prefix setup/first-start-wizard run build
```

The browser tests in `cockpit/e2e` run the exact bundle against a mocked backend in Chromium, Firefox, and WebKit, on desktop and mobile sizes. They check behavior, inert rendering of hostile text, keyboard use, layout, and accessibility with axe:

```bash
npm --prefix cockpit exec -- playwright install chromium firefox webkit
npm --prefix cockpit run test:browser
```

Use a browser only when the property needs one. Check status codes, headers and redirects with curl, as `tests/vm/guest-test.sh` does.

### Nix configuration

`scripts/nix-config-matrix.sh` evaluates the appliance and every reusable profile. It also requires that each configuration in `tests/nixos/invalid/` fails with its own assertion, and that those in `tests/nixos/valid/` evaluate. `valid/security-boundaries.nix` asserts security properties of the evaluated appliance.

The same run checks the unit graph of each configuration with `tests/nixos/unit-graph.nix`: ordering cycles, the requirements of the essential units, conditions that would hide a fault, and units that would start a seeded application. `unit-graph-eval.nix` proves that each of these rules can fail.

It also refuses an option whose name occurs nowhere else (a common last word such as `port` always passes), a document that names a missing option, and a port option that `nasInternal.appliancePorts` does not list (`scripts/check-options.py`).

### Kinds of defects that the checks look for

The review of the whole project (#462) found mostly omissions between two parts that are each correct. Prefer a rule that finds the next one to a test of the single case.

| Defect | What finds the next one |
|---|---|
| A service gets a port, but applications can still claim it | One list, `appliancePorts`, feeds the firewall, the assertions and V2; `options.nix` compares it with every port option |
| A unit uses the pool or the secrets and keeps running after locking | `unit-graph.nix` |
| An option without effect; a document with a wrong option, program or unit | `check-options.py`, `validate-doc-links.py` |
| Two values decide the contents of a file, but only one is in its name | Name the file by the digest of the whole structure that it is made from, as `signInFile` does |
| A proxy gives up before the program behind it | `ProxyLimitTests` |
| A step fails after the change took effect | `tests/test_v2_transaction_faults.py` breaks every step in turn; new steps go into its list |
| A rule that chooses between keeping and deleting data | A pure function in a `*rule` package with a Gobra contract |
| Concurrent code without the race detector, a command without a test | CI runs `-race` on every package; `go-coverage.py` refuses commands that no test runs |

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
