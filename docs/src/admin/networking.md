# Networking

NetworkManager owns runtime network profiles. firewalld owns mutable nftables policy. NixOS seeds the initial trusted-interface configuration, after which normal network changes can be made through Cockpit/NetworkManager without maintaining a second NAS-specific network database.

Interfaces not listed in `nas.trustedInterfaces` remain fail-closed by default.

## Normal access

| Purpose | Address |
|---|---|
| Application landing page | `https://<nas-hostname>.local/` |
| Cockpit after unlock | `https://<nas-hostname>.local/cockpit/` |
| Authentik | `https://<nas-hostname>.local/identity/` |
| CopyParty | `https://<nas-hostname>.local/shares/` |
| CopyParty WebDAV | `https://<nas-hostname>.local/shares/dav/` |
| Native CopyParty share links | `https://<nas-hostname>.local/shares/s/` |

Every interface is a path on one hostname. Set `nas.identity.publicHost` to
change it, for example to a DNS name or to `name:port` when a router forwards
an external port to the appliance's HTTPS port. Caddy, Authentik redirects and
Cockpit's allowed origin all follow that setting, and Caddy answers no other
name. A Managed Services V2 route with a `hostname` exposure is the only way to
serve an application on an additional name. Authentik signs users in only on the
name of the appliance, so such a route cannot use `mode: identity`: validation
reports `route-auth`. The application then signs its users in itself
(`mode: upstream`), or everyone on the network may use it (`mode: public`). An
on-demand application needs `mode: identity` and therefore a path.

The NAS announces such a name in the LAN if it ends in `.local`, for example
`immich.local`. Use only one part before `.local`: many computers look up no
longer name there. Any other name needs an entry in your DNS server that leads
to the NAS. The certificate comes from the CA of the NAS in both cases.

Cockpit is served only at `/cockpit/`; it has no TCP listener and no other
route.

## Locked-state recovery

Locked boot exposes no browser management endpoint. It serves only Authentik sign-in and the `nas_admin`-gated `https://<nas-hostname>.local/unlock/` page. If that is unavailable, use the local console, SSH with a provisioned recovery key, or hardware KVM to run `sudo nas-secrets activate`. After activation, sign in again through the normal Caddy route.

## Restoring network configuration

Normal network administration uses Cockpit Networking. A `nas-state` restore
that changes saved NetworkManager profiles requires `--allow-network-disconnect`
through the recovery terminal. The installed bundle does not include firewalld
configuration; recover it separately. If a different registry includes a
`firewall` authority, restoring changed firewall configuration also requires
this acknowledgement. Use this only with
working console or hardware KVM access: it acknowledges possible disconnection
and does not provide timed automatic rollback. Restores of unrelated settings
leave matching network files and services alone.

## Management ports

From the LAN firewalld zone (`nas.networking.firewall.zone`, default
`nas-lan`, holding `nas.trustedInterfaces`) the appliance always admits:

| Port | Purpose |
|---|---|
| 22/tcp | SSH |
| 80/tcp | HTTP (Caddy redirects to HTTPS) |
| 443/tcp, 443/udp | HTTPS and HTTP/3 through Caddy |
| 5353/udp | mDNS (`<nas-hostname>.local` and the `.local` names of applications) |
| 2443/tcp | ntfy through Caddy, with `nas.observability.ntfy.enable` (`nas.observability.ntfy.publicPort`) |
| 3493/tcp | NUT, with `nas.power.ups.mode = "netserver"` |

The paths `/`, `/identity`, `/flows`, `/setup`, `/settings`, `/unlock`,
`/cockpit`, `/metrics`, `/victoriametrics`, `/alerts`, `/notifications`, `/mcp` and
`/.well-known/oauth-protected-resource` of the appliance hostname are reserved in the same way (`route-reserved`).

Ports 22, 80, 443 and 5353 belong to the appliance. A Managed Services V2 listener cannot
expose one of them, and a host-network listener cannot redirect to one with
`targetPort`; validation reports `listener-reserved`. An isolated application
may list 80 or 443 in `network.allowedHostPorts` to reach Caddy (for example
for single sign-on through the appliance hostname), but never 22 or 5353;
validation reports `network-policy`.

## Optional ports

Syncthing, NUT, TFTP, and other optional listeners are opened only when their feature and firewall policy require them. Use Cockpit Networking or `firewall-cmd` to inspect the effective runtime policy.

## Networks beside the LAN

A VPN is a network of its own. Name it and its interface in the configuration of
the NAS:

```nix
nas.networking.overlays.vpn = {
  interface = "wg0";
  management = [ ];
};
```

For Tailscale and NetBird, use [`nas.remoteAccess`](remote-access.md) instead; it
adds the network itself. The NAS does not set up any other VPN. Its interface comes
from something else on the system, and may appear later. Nothing is open on a new network. You
decide for each application where it can be reached:

```yaml
schemaVersion: 3
services:
  photos:
    name: Photos
    workload: {kind: daemon}
    runtime: {type: oci, image: registry.example/photos:1}
    routes:
      web:
        target: {type: http, port: 8080}
        exposure: {type: path, paths: [/photos]}
        auth: {mode: identity}
        networks: [lan, vpn]
    listeners:
      sync: {protocol: tcp, exposure: {port: 9001}}
```

- `networks` belongs to a route or a listener. The default is `[lan]`, so `sync`
  above is open at home only. With `[vpn]` alone it is closed at home.
- Clients use the normal address of the NAS on every network. The VPN has to lead
  that name to the NAS, for example with a route to its address at home. The
  sign-in and the certificate then stay the same.
- A network on which an application or the console is open also serves the sign-in
  and the start page. The start page lists all applications of a user, also those
  that are not open there.
- `management` opens parts of the administration: `"ssh"` for port 22, and
  `"console"` for Cockpit and the monitoring pages. ntfy, NUT and mDNS stay at
  home, and so does everything while the NAS is locked, except SSH. A network with
  `"ssh"` can also [replace the LAN](remote-access.md#administer-the-nas-only-over-the-vpn)
  for the administration.
- An application that names a network that the NAS does not have is refused with
  `network-unknown`.
- [Buddy Backup](backups.md#buddy-backup) listens on TCP port 28420 of these networks, never on the LAN, and only while it has a buddy.
- `nas.networking.overlays` needs the firewall of the NAS.

A port that you publish with `podman run -p` is open on the LAN, and on no other
network.

## Container network default

OCI, Python, Quadlet and Compose applications run on their own isolated Podman network unless
the service sets `network: {mode: host}`. A host-network container shares the
loopback interface of the NAS and can reach local management listeners. With
`sandbox.userNamespace: host` it also reaches those that only root may use. So
request host networking only for images you would trust as a program of the NAS
itself.

### What an isolated application can reach

Two settings under `network` decide about outgoing connections. They do not
depend on each other:

| Setting | Decides about | Default |
|---|---|---|
| `outboundDefault: allow` or `deny` | public IPv4 addresses, which means the internet | `allow` (`deny` for a coding session) |
| `lanAccess: true` or `false` | every other IPv4 address: your home network, networks behind your router or a VPN, virtual machines, `100.64.0.0/10`, link-local addresses and multicast | `false` |

With the defaults an application reaches the internet, but not your router, your
television or another computer at home. It can still look up names: Podman's
resolver on the NAS asks for it. To open a single device, list it. An entry
works with every combination of the two settings:

```yaml
network:
  allowedEgress:
    - {cidr: 192.168.1.20/32, ports: [1883]}
```

- The NAS itself is not part of the local network here. `allowedHostPorts` lists
  the ports of the NAS that the application may open.
- Applications do not reach each other, not even through a listener that is open
  to the local network. A [connection](#connect-two-applications) is the only
  exception.
- The address decides, not the cable. A device at home with a public IPv4
  address counts as the internet, and so does the public address of your router.
- Application networks carry only IPv4. An application that sets up IPv6 itself
  gets through only with `outboundDefault: allow` and `lanAccess: true`, because
  devices at home have public IPv6 addresses.

### Connect two applications

One application can offer a port to others, and another one can ask for it. Both
have to be written down, each in its own application:

```yaml
schemaVersion: 3
services:
  search:
    name: Search
    workload: {kind: daemon}
    runtime: {type: oci, image: registry.example/search:1}
    interfaces:
      api: {protocol: tcp, port: 8080}
  assistant:
    name: Assistant
    workload: {kind: daemon}
    runtime: {type: oci, image: registry.example/assistant:1}
    connections:
      - {service: search, interface: api}
```

`port` is the port on which the program listens inside its container. The
assistant now reaches it at `http://api.search.internal:8080`; the name is
always `<interface>.<application>.internal`. In a Compose application, add
`runtimeTarget` with the name of the container, on either side.

- Only `assistant` can use the connection, only this port, and only in this
  direction. The search application cannot open a connection back, unless it has
  one of its own.
- Nothing is opened on the NAS, the local network or the internet. There is also
  no sign-in: a program that needs one must do that itself.
- Cockpit asks before it saves a new connection.
- You cannot remove, rename or turn off an application while an enabled one is
  connected to it. The error names the connection. Remove the connection first.
- A restart of either side does not end the arrangement. If the search
  application is stopped, the assistant gets a normal connection error. A
  connection does not start the other application; add it to `dependencies` if it
  has to run first.
- Both need a network of their own (`network.mode: isolated`, the default) without
  a VLAN. System services, virtual machines and sessions cannot take part.

### Image builds and containers started by hand

The image build of a Python application, `podman build`, and a container that you
start with `podman run` use Podman's own network. They reach the internet and
Podman's resolver. They reach no other port of the NAS, no private address and no
application. This applies once the applications were set up for the first time. A
network that you create with `podman network create` has no access at all.

## Isolated applications sharing a container port

Applications on isolated networks can listen on the same container port. In
`routes.web.target.port` write the port on which the program listens **inside
its container**; nothing else has to be chosen:

```yaml
schemaVersion: 3
services:
  alpha:
    name: Alpha
    workload: {kind: daemon}
    runtime:
      type: oci
      image: docker.io/library/python:3-alpine
      command: [python, -m, http.server, "8080"]
    network: {mode: isolated, outboundDefault: deny}
    routes:
      web:
        target: {type: http, port: 8080}
        exposure: {type: path, paths: [/alpha]}
        auth: {mode: identity}
```

A second application may use port `8080` as well. Assign the group
`application.<service>.access` in Authentik as usual.

The NAS gives each such port a loopback address of its own, on port 1000. Only
Caddy and `root` can connect to it, so other local users cannot go around the
sign-in. To see the address, run `podman port systemd-nas-v2-<id>`. A `listener`
is only needed for clients that do not use the web, and its `exposure.port` must
be free on the NAS.
