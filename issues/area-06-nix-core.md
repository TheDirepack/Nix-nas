# Issue: NixOS Modules & Configuration — Unfixed CodeRabbit Findings

**Area:** `modules/nas/config/*.nix`, `modules/nas/internal/*.nix`, `modules/nas/options/*.nix`, `installation/`
**Status:** Open — no PR opened (findings #60, #63 have PRs #177, #160 but CI not passed)
**Related findings:** #51-#59, #61, #62, #64-#67 (unfixed); #60 (PR #177), #63 (PR #160)

## P0 Findings (fix first)

### #54 — Major — `pkgs.sudo` in `path` shadows setuid sudo wrapper; SMART scans fail
**File:** `modules/nas/config/observability.nix:334`
**Description:** Nix store `sudo` lacks setuid bit; every SMART scan fails, `NasSmartHealthFailed` and `NasDiskTemperatureHigh` never fire. Put `/run/wrappers` in `path` so the NixOS setuid `sudo` is used. Remove `pkgs.sudo`.

### #62 — Major — `bootstrapPassword` embedded in generated store script
**File:** `modules/nas/config/application-services.nix:551`
**Description:** Initial admin password is recoverable from `/nix/store`. Should not embed bootstrap password in store scripts.

### #67 — Major — Public bootstrap password assigned to local administrator
**File:** `modules/nas/internal/base.nix:24`
**Description:** Local console/KVM access with sudo via a publicly known bootstrap password. Should require password change on first login or use a unique random password.

## Other Findings

### #51 — Minor — Interactive runs not handled like `nas-zfs-export-recovery-key`
**File:** `modules/nas/internal/zfs-tools.nix:295`

### #52 — Minor — `/var/lib/nas-control` assertion not checked against restored dataset path
**File:** `modules/nas/config/storage-monitoring.nix:347`

### #53 — Minor — Default NUT Web GUI port (9000) collides with Authentik port
**File:** `modules/nas/options/power.nix:78`

### #55 — Minor — `A: @nas_admin` entry not indented under `accs:`
**File:** `modules/nas/config/system.nix:46`

### #56 — Minor — `L+ /var/lib/containers` can delete existing Podman storage
**File:** `modules/nas/config/virtualization.nix:10`

### #57 — Minor — Inhibit rule never matches intended alert pairs
**File:** `modules/nas/config/observability.nix:380`

### #58 — Minor — `$10` expansion read as `$1` + `0` in `-d TYPE` validation
**File:** `modules/nas/config/observability.nix:93`

### #59 — Minor — SSH keys counted even if they can't actually log in
**File:** `modules/nas/config/install-readiness.nix:5`

### #61 — Minor — UPS daemon password passed as file path, not value
**File:** `modules/nas/config/observability.nix:535`

### #64 — Minor — Managed dataset pre-created in disko example
**File:** `installation/disko-fresh-pool-example.nix:40`

### #65 — Major — Stale telemetry not detected
**File:** `modules/nas/config/observability.nix:183`

### #66 — Minor — `get_secret` failures not propagated before staging
**File:** `modules/nas/internal/secret-tools.nix:355`

---

**Suggested fix order:**
1. P0 first: `modules/nas/config/observability.nix` (#54, #57, #58, #65) + `modules/nas/config/application-services.nix` (#62) + `modules/nas/internal/base.nix` (#67)
2. Remaining modules by file: #51-#53, #55-#56, #59, #61, #64, #66
