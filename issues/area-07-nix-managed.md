# Issue: Nix Managed Services — Unfixed CodeRabbit Findings

**Area:** `modules/nas/config/managed-services-*.nix`
**Status:** Open — no PR opened (finding #69 has PR #165 but CI not passed)
**Related findings:** #68, #70 (unfixed); #69 (PR #165)

## Findings

### #68 — Minor — Seed unit not ordered after ZFS mount
**File:** `modules/nas/config/managed-services.nix:95`
**Description:** Seed unit can run before ZFS datasets are mounted, causing seed failures. Should add `After=` requirement on ZFS mount units.

### #70 — Major — Restic executable not pinned for `resticprofile`
**File:** `modules/nas/config/managed-services-backup-profile.nix:40`
**Description:** Overridden restic packages may differ from the profiled version. Should pin restic to a specific version/hash.

---

**Suggested fix order:** Two small PRs or one combined PR for `modules/nas/config/managed-services.nix` (#68) and `modules/nas/config/managed-services-backup-profile.nix` (#70).
