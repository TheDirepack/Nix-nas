args:
let
  inherit (args) authentikPort authentikOutpostPort authentikOutpostPath cfg vaultwardenPort;
  identityHeaders = builtins.fromJSON (builtins.readFile ../../../services/nas_policy/identity-headers.json);
  caddyForwardAuth = ''
    ${args.lib.concatMapStringsSep "\n" (header: "request_header -${header}") identityHeaders}
    forward_auth 127.0.0.1:${toString authentikOutpostPort} {
      uri ${authentikOutpostPath}
      # The outpost's Caddy handler needs this exact trio to detect the
      # original request and build the authorize redirect.
      header_up X-Forwarded-Proto {scheme}
      # {http.request.hostport} keeps a non-standard external port
      # (QEMU forwards :8443); on a 443 deployment it equals {host}.
      header_up X-Forwarded-Host {http.request.hostport}
      header_up X-Forwarded-Uri {uri}
      header_up X-Original-URL {http.request.scheme}://{http.request.hostport}{http.request.orig_uri}
      copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Entitlements X-Authentik-Name X-Authentik-Email X-Authentik-Uid X-Authentik-Jwt X-Authentik-Meta-Jwks X-Authentik-Meta-Outpost X-Authentik-Meta-Provider X-Authentik-Meta-App X-Authentik-Meta-Version
    }
    @missingAuthentikIdentity not header X-Authentik-Username *
    respond @missingAuthentikIdentity 403
    request_header Remote-User {http.request.header.X-Authentik-Username}
    request_header Remote-Groups {http.request.header.X-Authentik-Groups}
    request_header Remote-Name {http.request.header.X-Authentik-Name}
    request_header Remote-Email {http.request.header.X-Authentik-Email}
    request_header Remote-UID {http.request.header.X-Authentik-Uid}
  '';
  # Authentik's native UI needs inline script/style support. Only its own
  # routes use this compatibility fallback; existing upstream CSP wins.
  authentikCsp = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self'; base-uri 'self'; form-action 'self' ${args.lib.concatStringsSep " " cfg.identity.samlFormActionOrigins}";
  authentikCookieHeaders = ''
    header_down Set-Cookie "(?i)^(authentik_session=[^;]*(;[^;]*)*);[ ]*SameSite=None(;.*|$)" "$1; SameSite=Lax$3"
    header_down Set-Cookie "^authentik_device=(.*)$" "authentik_device=$1; Secure; HttpOnly"
  '';
  caddyOnDemandTransport = ''
    transport http {
      # Allow idle on-demand backends to stop promptly.
      keepalive 5s
    }
  '';
  copypartySsoProxy = ''
    reverse_proxy unix//run/copyparty/http.sock
  '';
  vaultwardenProxy = ''
    reverse_proxy 127.0.0.1:${toString vaultwardenPort} {
      header_up X-Real-IP {remote_host}
      header_up X-Forwarded-Proto https
    }
  '';
in
{
  inherit
    caddyForwardAuth
    authentikCsp
    authentikCookieHeaders
    caddyOnDemandTransport
    copypartySsoProxy
    vaultwardenProxy
  ;
}
