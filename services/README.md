# Control-plane services

These modules back installed appliance commands and finite reconciliation helpers. Managed Services V2 is compiler-driven: request authorization belongs to Caddy + Authentik and service lifecycle is projected into native systemd/Podman/libvirt mechanisms rather than owned by a resident controller. There is no supported V1 feature-state or managed-service compatibility layer.

The Go KeePass commands under `go/cmd/` own secret activation and the locked-boot unlock socket. The Python setup worker invokes `nas-keepass-setup` over stdin for KeePass-specific operations.

| Module | Responsibility |
|---|---|
| `nas_common.py` | Side-effect-free shared parsing and V2 application-capability helpers |
| `nas_setup.py` | First-start and guarded runtime account/V2 service orchestration |
| `nas_setup_config.py` | Setup schema and secure secret-input validation |
| `nas_identity_sync.py` | Authentik API operations and reserved Syncthing reconciliation |
| `nas_identity_model.py` | Pure identity/application-capability/account-plan models |
| `nas_cockpit_api.py` | Fixed privileged Cockpit action allow-list |
| `nas_operation_lock.py` | Cross-process conflict reservations |
| `nas_operation_journal.py` | Resumable workflow journal/manual-recovery boundary |
| `nas_state.py` | Signed state export, validation, diff, and restore |
| `nas_doctor.py` | Unified appliance diagnostics, including V2 desired/effective drift |
| `nas_syncthing_devices.py` | Narrow user-device declaration validation |

Managed Services V2 is implemented by the [Go multicall binary](../go/cmd/nas-v2/) and [V3 compiler](../go/internal/v2spec/). The remaining Python appliance services use its finite command API for V2 operations. See the [code map](../docs/development/code-map.md) for the Go subsystems and their tests.

## Dependency direction

```text
pure/common + V2 specification helpers
        ↑
compiler and runtime adapters
        ↑
finite command/reconciliation surfaces
        ↑
Nix wrappers and native systemd/Podman/libvirt units
```

Do not reintroduce a resident Managed Services controller, request-time authorization server, idle reaper, mutable V2 identity database, V1 compatibility authority, or application-name branches in generic adapters. Do not import one command entry point from another merely to reuse implementation details; move genuinely shared, side-effect-free behavior into a narrowly named helper module. Preserve test injection points when splitting large files.

Firewalld projection emits one JSON native-object manifest; the guarded apply
executes the corresponding `firewall-cmd` operations immediately after nmstate
and before systemd activation. No generated XML or XML re-parsing is involved.
