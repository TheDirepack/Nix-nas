{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    appliancePages
    authentikPort
    authentikOutpostPort
    authentikCsp
    authentikCookieHeaders
    caddyAdminAddress
    caddyForwardAuth
    caddyLog
    cfg
    ntfyOrigin
    siteHost
    siteOrigin
  ;
  authentikPathNoSlash = lib.removeSuffix "/" cfg.identity.authentikPath;
in
{
  config.services.caddy = {
    enable = true;
    openFirewall = false;
    # The full configuration is loaded from /etc/caddy/caddy_config; without
    # this, Caddy falls back to its TCP admin listener on localhost:2019.
    globalConfig = "admin ${caddyAdminAddress}";
    logFormat = ''format json'';
    virtualHosts.${siteHost}.extraConfig = ''
      tls internal
      encode zstd gzip
      ${builtins.readFile ../../../services/nas_policy/proxy-probes.caddy}
      header {
        -Server
        -X-Powered-By
        Strict-Transport-Security "max-age=31536000"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "no-referrer"
        Permissions-Policy "camera=(), microphone=(), geolocation=()"
        Cross-Origin-Embedder-Policy "require-corp"
        Cross-Origin-Opener-Policy "same-origin"
        Cross-Origin-Resource-Policy "same-origin"
      }

      # Authentik's own web interface sends its CSRF token in a header that the
      # next lines remove. Only the route to Authentik gets it back.
      vars authentik_csrf {http.request.header.X-Authentik-Csrf}

      # Recreate identity headers only from Authentik forward-auth.
      request_header -Remote-*
      request_header -X-Authentik-*
      request_header -Remote_*
      request_header -X_Authentik_*

      ${caddyLog}

      # Authentik bootstrap/global routes remain static until Caddy itself moves
      # behind a non-cyclic V2 bootstrap boundary.
      @authentikOutpost path /outpost.goauthentik.io/*
      handle @authentikOutpost {
        reverse_proxy 127.0.0.1:${toString authentikOutpostPort} {
          ${lib.optionalString (authentikOutpostPort == authentikPort) ''uri replace /outpost.goauthentik.io ${cfg.identity.authentikPath}outpost.goauthentik.io''}
          header_up Host {http.request.host}
          header_up X-Forwarded-Proto https
          header_up X-Forwarded-For {remote_host}
          header_down Location "^http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}(.*)$" "${siteOrigin}${cfg.identity.authentikPath}$1"
        }
      }
      handle ${authentikPathNoSlash} {
        redir * ${cfg.identity.authentikPath}
      }
      @authentikUi path ${cfg.identity.authentikPath}*
      handle @authentikUi {
        header ?Content-Security-Policy ${builtins.toJSON authentikCsp}
        reverse_proxy 127.0.0.1:${toString authentikPort} {
          ${authentikCookieHeaders}
          header_up X-Authentik-Csrf {vars.authentik_csrf}
          header_up Host {http.request.host}
          header_up X-Forwarded-Proto https
          header_up X-Forwarded-For {remote_host}
        }
      }
      @authentikFlows path /flows/*
      handle @authentikFlows {
        header ?Content-Security-Policy ${builtins.toJSON authentikCsp}
        uri replace /flows ${cfg.identity.authentikPath}flows
        reverse_proxy 127.0.0.1:${toString authentikPort} {
          ${authentikCookieHeaders}
          header_up Host {http.request.host}
          header_up X-Forwarded-Proto https
          header_up X-Forwarded-For {remote_host}
        }
      }
      # Managed Services V2 adds the routes of the applications.
      ${lib.concatMapStringsSep "\n" (page: page.handler) appliancePages}
      # Keep the already-issued setup capability usable across the final Caddy
      # transition. The setup service is absent after the subsequent reboot.
      handle /setup/api/first-start/job {
        reverse_proxy unix//run/nas-setup-api/setup.sock
      }
      handle /setup/api/reboot {
        reverse_proxy unix//run/nas-setup-api/setup.sock
      }
      handle /settings/syncthing {
        route {
          ${caddyForwardAuth}
          @missingSyncthingSettingsAccess {
            not header_regexp Remote-Groups (^|[|])(application[.]syncthing[.]access|nas_admin)([|]|$)
          }
          respond @missingSyncthingSettingsAccess 403
          redir * ${cfg.identity.authentikPath}if/flow/nas-user-settings/
        }
      }
      handle /settings* {
        redir * ${cfg.identity.authentikPath}if/user/
      }

      # Authentik owns the appliance home page and application launcher.
      handle {
        redir * ${cfg.identity.authentikPath}if/user/ 303
      }
    '';
    # ntfy has no sub-path support: its topics and web app need a whole origin.
    # It checks its own credentials, so phones and scripts work without a browser.
    virtualHosts.${lib.removePrefix "https://" ntfyOrigin} = lib.mkIf cfg.observability.ntfy.enable {
      extraConfig = ''
        tls internal
        header {
          -Server
          Strict-Transport-Security "max-age=31536000"
          X-Content-Type-Options "nosniff"
          Referrer-Policy "no-referrer"
        }
        ${caddyLog}
        reverse_proxy 127.0.0.1:${toString cfg.observability.ntfy.port}
      '';
    };
  };
}
