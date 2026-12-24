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

Releases before this layout used `/console/` for Cockpit and `/dav/` for
WebDAV. An unmodified seeded route in the desired state moves to the new path on
upgrade. Update bookmarks and WebDAV clients.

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
local root process. Containers created before this default changed that relied
on the host network implicitly need either `mode: host` or route and listener
publications like the example below.

## Isolated applications sharing a container port

Two isolated OCI/Quadlet applications can both listen on container port `8080`,
but they need different host-side publication ports. In the existing V2 model,
`routes.web.target.port` is the endpoint Caddy connects to **on the host**, not
necessarily the container port. Set a matching TCP listener's `exposure.port`
to that host port and its `targetPort` to the container port:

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
    listeners:
      web:
        protocol: tcp
        exposure: {port: 18080}
        targetPort: 8080
        firewall: false
    routes:
      web:
        target: {type: http, host: 127.0.0.1, port: 18080}
        exposure: {type: path, paths: [/alpha]}
        auth: {mode: identity}
```

Configure the application's native server to listen on `8080`; V2 does not
change its native listening port. For a second application, use a different
service ID, path, and host port (for example `beta`, `/beta`, and `18081`), retaining `targetPort: 8080`. Assign the appropriate
`application.<service>.access` group in Authentik as usual.

This produces one loopback-only mapping per app (`127.0.0.1:18080:8080/tcp`
and `127.0.0.1:18081:8080/tcp`). `firewall: false` avoids a direct LAN listener;
the route grants host-to-container access to the translated container port.
Without remapping, routes retain same-port publication.

Choose unused host ports explicitly; there is no automatic port allocator.
Do not use 2443 while ntfy is enabled. Validation rejects isolated route publications overlapping another V2 service's
declared listener or local route backend, including disabled declarations.
Save through the existing revision-checked editor so concurrent edits cannot
silently replace one another. Ports occupied by software outside V2 are not
discovered by offline validation; a runtime bind failure must be repaired by
choosing an unused port, not by widening the bind address or firewall rules.
