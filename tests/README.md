# Test layout

| Path | Content |
|---|---|
| `../go/**/*_test.go` | Go tests and fuzz targets, beside the code |
| `test_*.py` | Tests of the built commands, the scripts and the evaluated configuration |
| `js/` | Tests of the browser code that need no browser |
| `../cockpit/e2e/` | Playwright and axe tests of the built pages |
| `bats/` | Clean-up of the VM scripts |
| `nixos/` | NixOS VM tests, valid and invalid configurations |
| `vm/` | Scripts that run inside the VM and install it |
| `browser/` | Browser tests against an installed NAS |

[Testing](../docs/development/testing.md) says how to run them and when to write a proof, a test or a fuzz target. [QEMU and installer tests](../docs/development/vm-testing.md) describes the VMs.

Call the code and check its result. Do not search source text for strings.
