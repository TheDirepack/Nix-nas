args:
let
  inherit (args) authentikPort authentikOutpostPort authentikOutpostPath caddyLoopbackAddress cfg identityAdminGroup siteOrigin;
  identityHeaders = builtins.fromJSON (builtins.readFile ../../../services/nas_policy/identity-headers.json);
  caddySiteHeaders = { full ? false }: ''
    tls internal
    encode zstd gzip
    import nas_site_policy
    header {
      -Server
      ${args.lib.optionalString full ''
        -X-Powered-By
        # The certificate authority is new after a reinstallation. A browser that
        # remembers this header then offers no way past the warning.
        Strict-Transport-Security "max-age=86400"
      ''}
      X-Content-Type-Options "nosniff"
      Referrer-Policy "no-referrer"
      Permissions-Policy "camera=(), microphone=(), geolocation=()"
      Cross-Origin-Embedder-Policy "require-corp"
      Cross-Origin-Opener-Policy "same-origin"
      Cross-Origin-Resource-Policy "same-origin"
    }
  '';
  authentikOutpostRoute = { full ? false }: ''
    @authentikOutpost path /outpost.goauthentik.io/*
    handle @authentikOutpost {
      reverse_proxy 127.0.0.1:${toString authentikOutpostPort} {
        header_up Host {http.request.host}
        header_up X-Forwarded-Proto https
        ${args.lib.optionalString full ''
          header_up X-Forwarded-For {remote_host}
          header_down Location "^http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}(.*)$" "${siteOrigin}${cfg.identity.authentikPath}$1"
        ''}
      }
    }
  '';
  caddyForwardAuth = { cockpitJwt ? false }: ''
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
      copy_headers X-Authentik-Username X-Authentik-Groups X-Authentik-Name X-Authentik-Email X-Authentik-Uid${args.lib.optionalString cockpitJwt " X-Authentik-Jwt"}
    }
    @missingAuthentikIdentity not header X-Authentik-Username *
    respond @missingAuthentikIdentity 403
    request_header Remote-User {http.request.header.X-Authentik-Username}
    request_header Remote-Groups {http.request.header.X-Authentik-Groups}
    request_header Remote-Name {http.request.header.X-Authentik-Name}
    request_header Remote-Email {http.request.header.X-Authentik-Email}
    request_header Remote-UID {http.request.header.X-Authentik-Uid}
    import nas_strip_session
  '';
  # Authentik's native UI needs inline script/style support. Only its own
  # routes use this compatibility fallback; existing upstream CSP wins.
  authentikCsp = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self'; base-uri 'self'; form-action 'self' ${args.lib.concatStringsSep " " cfg.identity.samlFormActionOrigins}";
  authentikCookieHeaders = ''
    # Preserve the native session cookie for cross-site SAML POST callbacks.
    header_down Set-Cookie "^authentik_device=(.*)$" "authentik_device=$1; Secure; HttpOnly"
  '';
  # Authentik's interface and flows. csrf is a directive that gives Authentik its
  # own CSRF header back where the site strips identity headers. matcher selects the
  # requests that reach Authentik.
  authentikProxy = csrf: ''
    header ?Content-Security-Policy ${builtins.toJSON authentikCsp}
    reverse_proxy 127.0.0.1:${toString authentikPort} {
      ${authentikCookieHeaders}
      ${csrf}
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
      transport http {
        local_address ${caddyLoopbackAddress}
      }
    }
  '';
  authentikRoutes = { csrf ? "", matcher ? "path ${cfg.identity.authentikPath}*" }: ''
    handle ${args.lib.removeSuffix "/" cfg.identity.authentikPath} {
      redir * ${cfg.identity.authentikPath}
    }
    @authentikUi {
      ${matcher}
    }
    handle @authentikUi {
      ${authentikProxy csrf}
    }
    # The web interface of Authentik uses this address without its path prefix.
    @authentikFlows path /flows/-/default/authentication/
    handle @authentikFlows {
      uri replace /flows ${cfg.identity.authentikPath}flows
      ${authentikProxy csrf}
    }
  '';
  # Caddy never logs a request body, and it redacts Cookie and Authorization.
  # The setup capability authenticates its holder too, so no log may keep it.
  caddyLogFormat = ''
    format filter {
      request>headers>X-Nas-Setup-Capability delete
      # ntfy clients that cannot set a header send their login here.
      request>uri query {
        replace auth REDACTED
      }
      wrap json
    }
  '';
  caddyLog = ''
    log {
      output file ${args.config.services.caddy.logDir}/access.log {
        mode 0640
        roll_size 100MiB
        roll_keep 10
        roll_keep_for 720h
      }
      ${caddyLogFormat}
    }
  '';
  # Authentik joins group names with "|" and nothing else.
  adminGroupPattern = "(^|[|])${identityAdminGroup}([|]|$)";
  # Refuses a request while the administration is closed on the LAN.
  refuseClosed = name: ''
    @page_${name}_closed {
      not vars nas_beside_lan yes
      file {
        root ${args.lanManagementRuntime}
        try_files /closed
      }
    }
    respond @page_${name}_closed "The administration of this NAS is closed on this network." 403
  '';
  # A page of the appliance at /NAME that only administrators may open.
  adminPage = { name, upstream, directives ? "", proxy ? "", cockpitJwt ? false }: ''
    @page_${name} path /${name} /${name}/*
    handle @page_${name} {
      route {
        ${refuseClosed name}
        ${caddyForwardAuth { inherit cockpitJwt; }}
        @page_${name}_denied not header_regexp Remote-Groups ${adminGroupPattern}
        respond @page_${name}_denied "This page requires a NAS administrator account." 403
        ${directives}
        reverse_proxy ${upstream} {
          # Must match identityStreamLimit in go/internal/caddy/caddy.go.
          stream_timeout 8h
          # Each change of an application reloads Caddy. Without this the page that
          # made the change loses its connection and never shows the result.
          stream_close_delay 8h
          ${proxy}
        }
      }
    }
  '';
  appliancePages = import ./appliance-pages.nix { inherit cfg adminPage refuseClosed; inherit (args) lib ntfyOrigin; };
in
{
  inherit
    caddyForwardAuth
    caddySiteHeaders
    authentikOutpostRoute
    caddyLog
    caddyLogFormat
    authentikProxy
    authentikRoutes
    adminGroupPattern
    appliancePages
  ;
}
