# QEMU and installer tests

All VM tests use disposable disks inside QEMU. They do not touch disks, pools, users or services of the host.

## Development VM

For work on a host without Nix. The first start downloads the NixOS ISO, installs the `nas-qemu` configuration and saves a clean snapshot. Nix and all tests run inside the guest.

```bash
./scripts/vm-dev.sh      # start or reuse the VM, copy the worktree into it, print the URLs
./scripts/vm-run.sh CMD  # run one command in the guest
./scripts/vm-pytest.sh   # restore the clean snapshot, copy the worktree, rebuild, run every test
./scripts/vm-stop.sh     # stop it and keep the disks
./scripts/vm-reset.sh    # delete the disks; the ISO stays
```

- Launcher and setup: `https://nas-test.local:8443/`
- Authentik: `https://nas-test.local:8443/identity/`
- Cockpit: `https://nas-test.local:8443/cockpit/`

Before setup, sign in as `akadmin` with the password that `vm-dev.sh` tells you how to read. The browser must resolve `nas-test.local` to `127.0.0.1`.

`vm-pytest.sh` resets both disks first. Save what you need for a diagnosis before you run it again.

## Modes of `qemu-test.sh`

```bash
nix develop .#qemu-test -c ./scripts/qemu-test.sh MODE
```

| Mode | Purpose |
|---|---|
| `static` | Preflight, flake evaluation, and the builds of `nas-ci-ready` and `nas-qemu`. |
| `native` | The NixOS VM test. The same as `nix build .#checks.x86_64-linux.nas-vm -L`. |
| `installer` | Starts the installer image as a USB stick with legacy BIOS, answers its dialogue over the serial console, checks the first boot, and then runs the whole life of an appliance on that disk. |
| `installer-uefi` | The same dialogue with OVMF firmware. Stops after the first boot and the first-start page. |
| `all` | `static`, `native`, then `installer`. |
| `persistent-start`, `-test`, `-stop`, `-reset` | What the `vm-*.sh` scripts call. |
| `clean` | Deletes the cache directory with its disks, ISO and logs. |

`scripts/qemu-final-browser.sh` then boots a disposable overlay of the installed system and runs the browser tests against it.

The host needs Linux, `qemu-system-x86_64`, `qemu-img`, `expect`, `bsdtar`, `curl`, `jq`, Python and OpenSSH; the development shell provides them. `static`, `native` and `all` also need Nix with flakes. Without a usable `/dev/kvm`, QEMU emulates the CPU and is much slower. The guest needs the network for flake inputs and store paths.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `NAS_QEMU_CACHE_DIR` | `~/.cache/nixos-nas-qemu` | ISO, boot files, disks and logs. Must be a directory of its own. |
| `NAS_QEMU_STATE_DIR` | `state` in the cache directory | Disks and console logs. |
| `NAS_INSTALLER_IMAGE` | built from the source | The installer image to test. Without it, the two installer modes need Nix. |
| `NAS_QEMU_OVMF_CODE`, `NAS_QEMU_OVMF_VARS` | from the development shell | UEFI firmware and its empty variables. |
| `NAS_NIXOS_CHANNEL` | `nixos-26.11` | Channel of the official ISO, which only the development VM uses. |
| `NAS_NIXOS_ISO_URL`, `NAS_NIXOS_ISO_SHA256` | from the channel | Another ISO and its checksum. |
| `NAS_QEMU_MEMORY_MIB`, `NAS_QEMU_CPUS` | `8192`, `4` | Size of the VM. |
| `NAS_QEMU_OS_DISK_GIB`, `NAS_QEMU_DATA_DISK_GIB` | `64`, `8` | Size of the disks. Run `vm-reset.sh` after a change. |
| `NAS_QEMU_SSH_PORT`, `NAS_QEMU_HTTPS_PORT` | `2222`, `8443` | Ports on the host. |
| `NAS_QEMU_HOST_BIND_ADDRESS` | `127.0.0.1` | `0.0.0.0` lets other machines reach the VM. |
| `NAS_QEMU_HOST_CACHE` | `0` | With `1`, a fresh installer run gives the guest the system that the host already built, over a signed read-only cache. |
| `NAS_QEMU_*_TIMEOUT` | from `tests/vm/timeout-budget.json` | Limits for one run. |

## After a failure

The guest prints its failed units, the end of the journal and the state of ZFS. The state directory keeps `installer-console.log`, `installed-console.log` and `post-switch-console.log`. A test stops only a VM that it started itself.
