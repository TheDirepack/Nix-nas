# Networking and remote access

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
| Native CopyParty share links | `https://<nas-hostname>.local/share/` |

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

Cockpit is served only at `/cockpit/`; it has no TCP listener and no other
route. CopyParty share links stay at `/share/` because CopyParty requires its
share folder at the top level.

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
| 5353/udp | mDNS (`<nas-hostname>.local`) |
| 2443/tcp | ntfy through Caddy, with `nas.observability.ntfy.enable` (`nas.observability.ntfy.publicPort`) |
| 3493/tcp | NUT, with `nas.power.ups.mode = "netserver"` |

The paths `/`, `/identity`, `/flows`, `/setup`, `/settings`, `/unlock`,
`/cockpit`, `/metrics`, `/victoriametrics`, `/alerts` and `/notifications` of the
appliance hostname are reserved in the same way (`route-reserved`).

Ports 22, 80, 443 and 5353 belong to the appliance. A Managed Services V2 listener cannot
expose one of them, and a host-network listener cannot redirect to one with
`targetPort`; validation reports `listener-reserved`. An isolated application
may list 80 or 443 in `network.allowedHostPorts` to reach Caddy (for example
for single sign-on through the appliance hostname), but never 22 or 5353;
validation reports `network-policy`.

## Optional ports

Syncthing, NUT, TFTP, and other optional listeners are opened only when their feature and firewall policy require them. Use Cockpit Networking or `firewall-cmd` to inspect the effective runtime policy.

## Container network default

OCI, Python, Quadlet and Compose applications run on their own isolated Podman network unless
the service sets `network: {mode: host}`. A host-network container runs as
root on the host's loopback interface and can reach every local management
listener, so request host networking only for images you would trust as a
local root process.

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
