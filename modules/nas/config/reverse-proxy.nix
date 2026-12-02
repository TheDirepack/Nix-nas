{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    authentikPort
    authentikOutpostPort
    caddyAdminAddress
    caddyForwardAuth
    caddyOnDemandTransport
    cfg
    siteHost
    siteOrigin
  ;
  authentikPathNoSlash = lib.removeSuffix "/" cfg.identity.authentikPath;
  # Dynamic Authentik pages supply their own nonce CSP; never replace it.
  authentikCsp = "default-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'";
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

      # Recreate identity headers only from Authentik forward-auth.
      request_header -Remote-User
      request_header -Remote-Groups
      request_header -Remote-Name
      request_header -Remote-Email
      request_header -Remote-Role
      request_header -X-Authentik-Username
      request_header -X-Authentik-Groups
      request_header -X-Authentik-Name
      request_header -X-Authentik-Email

      log {
        output file ${config.services.caddy.logDir}/access.log {
          mode 0640
          roll_size 100MiB
          roll_keep 10
          roll_keep_for 720h
        }
        format filter {
          request>headers>X-Nas-Setup-Capability delete
          wrap json
        }
      }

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
          header_up Host {http.request.host}
          header_up X-Forwarded-Proto https
          header_up X-Forwarded-For {remote_host}
        }
      }
      # V2 owns all application routes; no app-specific Caddy redirects are needed.
      # Trailing-slash canonicalization and route handling are defined in the V2
      # seed (managed-services-seed-v2.nix) and applied via generic Caddy primitives.

      # V2 application routes handle prefix stripping, headers, and lifecycle
      # without app-specific Caddy branches.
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
            not header_regexp Remote-Groups (?i)(^|[|,][[:space:]]*)(application\.syncthing\.access|nas_admin)([[:space:]]*[|,]|$)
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
  };
}
