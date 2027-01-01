# ADR-0001: Authentik-only browser access

## Status

Accepted. This document describes the implemented permissioned-socket design.

## Context

Authentik owns browser authentication, MFA, and application memberships. Local
PAM administrators, console access, SSH recovery keys, and hardware KVM provide
the recovery plane when Authentik or the protected stack is unavailable.

Cockpit needs a Unix host session to execute administrative work. The appliance
starts one shared privileged bridge using Cockpit's native `--local-session`
mode. Caddy's authentication and authorization checks protect access to it.

## Decision

- Network browser access to Cockpit passes through Caddy and Authentik. The
  bootstrap proxy and the installed proxy require membership of `nas_admin`
  before connecting to Cockpit.
- Cockpit listens only on `/run/nas-cockpit-sso/ws.sock`, which only root can open.
  It inherits this socket from systemd and may not bind TCP listeners. The packaged Cockpit TCP socket is disabled.
- `nas-cockpit-gate` listens on `/run/nas-cockpit-sso/gate.sock`, owned by root
  and the Caddy group with mode `0660`. Caddy sends every Cockpit request there.
- `cockpit-ws --no-tls --local-session cockpit-bridge` runs the shared host
  session. It does not independently validate Authentik JWTs or create a
  different Unix account/session for each browser user. The permissioned Unix
  socket and Caddy are the authentication boundary.
- Caddy removes client-supplied identity headers, obtains identity from the
  Authentik outpost, and checks the route's groups on each HTTP request.
  V2 generates capabilities and routes but never assigns human memberships.
- A WebSocket upgrade is one HTTP request, and forward authentication does not
  see the messages after it. The gate therefore checks both ends.
  - A new connection needs a live access token of an administrator. The gate sends
    the token of the sign-in (`X-Authentik-Jwt`) to the userinfo address of
    Authentik, which refuses the token of an ended session or a disabled account,
    and otherwise lists the groups that the user has now.
  - Every 20 seconds after that it reads the user and their browser sessions with
    the API token of the appliance, because the access token lasts only one hour.
    It closes the connections when the user is no enabled member of `nas_admin`
    any more, or when one of the sessions from the time of the sign-in ended.
    Authentik does not say which session belongs to a token, so a sign-out in one
    browser also ends the Cockpit connections of the same user in another.
  - While Authentik does not answer, the last good answer counts for ten minutes.
- Caddy still closes every connection after eight hours (`stream_timeout`).
- Authentik does not run before setup. The setup wizard and its API ask for a
  code of 12 random letters, which only the console and root can read and which
  every start replaces until setup completes. The browser sends it as the password
  of HTTP Basic, so the login needs no page, cookie or token. Nothing but the wizard is served, and
  the code opens nothing after setup. Setup creates the databases of Authentik and
  verifies the chosen administrator before it retires the bootstrap authority.
- After setup, locked boot serves Authentik sign-in (running on a per-boot key)
  and a `nas_admin`-gated `/unlock/` page whose backend feeds
  `nas-secrets activate-stdin`. It exposes no browser management endpoint;
  unlock restarts Authentik with its KeePass environment, which invalidates
  pre-unlock sessions. Recovery when that layer fails requires console,
  authorized SSH, or hardware KVM.

Implementation authority lives in `application-services.nix`,
`caddy-select.nix`, `caddy-helpers.nix`, `appliance-pages.nix`, and
`go/internal/cockpitgate`, whose decisions are in `go/internal/identityrule`. The behavioral Cockpit and Caddy tests cover their boundaries.

## Consequences

Browser users authenticate through Authentik without a second PAM login. All
users granted Cockpit access must be fully trusted appliance administrators:
they enter the same privileged host session. Authentik and Caddy record browser
access, but that does not give every backend command a separate Unix identity.

A sign-out, a removal from `nas_admin` or a disabled account ends the console
access of that sign-in within a minute, or within eleven minutes while Authentik
is down. An administrator who cannot wait restarts `nas-cockpit-sso.service`,
which disconnects every console user. Ending the connection ends the programs
that its page started; it does not undo work, and it does not stop jobs that run
in units of their own. See [Accounts and access](../src/admin/accounts.md).

There is no idle limit. Cockpit has one (`IdleTimeout`), but it acts on the
shared session: the activity of one user keeps the others signed in, and its end
disconnects all of them and ends their programs. It also protects nothing here,
because reloading the page opens a new session while the Authentik sign-in lasts.
The lifetime of that sign-in belongs to Authentik.

V2 routes served under paths on the management hostname share its browser
origin. Proxy capability checks and cross-origin response headers do not
isolate scripts by path. Applications sharing that origin must be trusted;
applications needing separate browser trust should use V2 hostname exposure.

The remaining origin boundary is tracked in
[Known risks](known-risks.md). Caddy's [streaming documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#streaming)
describes WebSocket tunneling, configuration-reload closure, and stream limits.

## Alternatives

For the end of access, three smaller designs were compared. A short stream limit
with a new connection would end the programs of every page at each limit, because
Cockpit ties them to the connection. Asking the forward-auth outpost again would
miss a removal from a group: it repeats the groups from the time of the sign-in.
Restarting Cockpit from the identity synchronizer would disconnect every user and
would miss a sign-out.

Authentik guarded the setup wizard at first. Setup then replaced the databases of
the service that it was signed in with, which needed a second login for the
progress and the final restart, and the first boot waited for a service that was
thrown away minutes later.

A second PAM login would introduce another browser authentication authority.
A custom token-to-Unix-session launcher would add token validation and session
lifecycle responsibilities that the current implementation does not provide.
Neither is part of the implemented design.
