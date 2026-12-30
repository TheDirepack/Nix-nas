# Live security and usability review — 2026-12-29

Hands-on review of the running appliance in the QEMU development VM, at source
version 0.1.27 (repository `042139e1`). The appliance was attacked and exercised
as four principals: anonymous (no account), a `nas_users` account with no
application grants, a `nas_users` account with file access only (the "attacker",
`mallory`), and a freshly created administrator (`boss`). The host system was not
in scope.

A separate static review of the same commit filed issues #508–#514 (Managed
Services V2 validation, storage/backup integrity, auth/LAN/DoS hardening, Cockpit
and wizard UI, runtime/CLI polish, and documentation), and #504/#503/#502/#501/
#500 record earlier by-hand findings. This review deliberately did **not** refile
those. It confirmed their access-control claims by live attack, and adds the
findings below.

## New findings filed from this review

- **#516 — Authentication hardening.** The appliance ships no Authentik
  authentication-flow blueprint, so sign-in is stock defaults with no NAS-added
  lockout. 30 rapid wrong passwords against
  `/identity/api/v3/flows/executor/default-authentication-flow/` were not
  throttled and the correct password was accepted immediately afterward;
  non-existent usernames are distinguishable by response timing (~2.0 s vs
  ~0.7 s) though the error text is identical. Separately, any `nas_users` member
  can self-issue a non-expiring `intent=api` token and an `intent=app_password`
  token (`201`), read the key (`view_key` `200`), and use the app-password as
  HTTP Basic to reach `/shares/` and `/shares/dav/` (`200`), bypassing the
  interactive login and any administrator-enabled MFA. Extends closed #406 (MFA
  recommended, not enforced) and closed #353 (unlock-API throttle only).

- **#517 — Syncthing portal discoverability.** A user granted
  `application.syncthing.access` gets no portal tile or link to
  `/settings/syncthing`, the page they are meant to use. Same class as #502/#501.

- **#518 — Stock Cockpit surface vs the account authority.** The shared root
  Cockpit session (`cockpit-ws --local-session`, by design) exposes the stock
  **Accounts** page, which creates local Linux accounts outside the Authentik
  authority the documentation treats as canonical; also an empty Health card on
  the stock System Overview.

## Boundaries that held under attack (no action needed)

- Route authorization for anonymous / no-grant / file-only / admin is correct
  across the Cockpit, Grafana, VictoriaMetrics, Alertmanager, CopyParty,
  Vaultwarden, Syncthing, setup, unlock, MCP, and ntfy routes.
- CopyParty confines a user to their own home. `../`, `%2e%2e`, `..%2f`,
  `....//`, doubled slashes, and case variants were all rejected; another user's
  home and the admin volume returned `403`. Uploaded HTML and SVG are served as
  `text/plain` (`no-html`), and `ban-403` throttling is active.
- Client-supplied identity headers (`Remote-User`, `Remote_User`,
  `X-Authentik-*`, `X-WEBAUTH-USER`) are stripped and do not reach backends.
- An ordinary user cannot read other users, groups, or events through the
  Authentik API, and cannot change another account, set another password,
  impersonate, or create a service account (all `403`).
- `nas-setup account apply` refuses to leave zero administrators and refuses to
  manage `root`.

## Confirmations of already-filed findings

- Weak-password floor and `root` as a managed account name: accepted a
  twelve-character single-repeat password and a one-character password live
  (already #504, #512).
- `nas-doctor` reports `degraded` because `nas-existing-datasets.service` is a
  skipped conditional unit (already #513).
- Documentation voice/US-UK/formatting issues (already #514).

## Hangar

Hangar is being audited in a separate effort and was intentionally left out of
this review. The incidental observations overlap #513's Hangar section
(world-readable `/etc/hangar/jobs` and `/var/lib/hangar/state`, the buddy
`makedirs` and token-bit docstring notes) and are not refiled here.

## Method notes

Testing drove the real Authentik single-sign-on flow (HTTP for the API matrix,
headless Chromium for the UI) against `https://nas-test.local:8443`. Four test
accounts (`alice`, `mallory`, `nobody1`, `boss`) and transient probe accounts
were created in the VM; the probe accounts were disabled afterward. The VM is a
disposable development instance and can be reset at will.
