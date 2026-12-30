{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    adminGroupPattern
    appliancePages
    authentikPort
    authentikOutpostPort
    authentikProxy
    authentikRoutes
    caddyAdminAddress
    caddyForwardAuth
    caddyLog
    caddyLogFormat
    cfg
    ntfyOrigin
    overlayNetworks
    signInDoor
    siteHost
    siteOrigin
  ;
  setupApi = import ../internal/setup-api-routes.nix;
  # The site of the appliance as one network sees it. console adds the pages of
  # the administrators. Only the LAN has the routes of the setup wizard, and
  # only on the others these pages ignore nas-lan-management.
  mainSite = { console, lan }: {
    # The log below replaces the default log of the module, which has no filter.
    logFormat = null;
    extraConfig = ''
      tls internal
      encode zstd gzip
      import nas_site_policy
      header {
        -Server
        -X-Powered-By
        # The certificate authority is new after a reinstallation. A browser that
        # remembers this header then offers no way past the warning.
        Strict-Transport-Security "max-age=86400"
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
      ${lib.optionalString (!lan) "vars nas_beside_lan yes"}

      # Recreate identity headers only from Authentik forward-auth.
      request_header -Remote-*
      request_header -X-Authentik-*

      ${caddyLog}

      # Authentik bootstrap/global routes remain static until Caddy itself moves
      # behind a non-cyclic V2 bootstrap boundary.
      @authentikOutpost path /outpost.goauthentik.io/*
      handle @authentikOutpost {
        reverse_proxy 127.0.0.1:${toString authentikOutpostPort} {
          header_up Host {http.request.host}
          header_up X-Forwarded-Proto https
          header_up X-Forwarded-For {remote_host}
          header_down Location "^http://127.0.0.1:${toString authentikPort}${cfg.identity.authentikPath}(.*)$" "${siteOrigin}${cfg.identity.authentikPath}$1"
        }
      }
      ${authentikRoutes { csrf = "header_up X-Authentik-Csrf {vars.authentik_csrf}"; }}
      # Managed Services V2 adds the routes of the applications.
      ${lib.optionalString console (lib.concatMapStringsSep "\n" (page: page.handler) appliancePages)}
      ${lib.optionalString lan ''
        # Keep the setup job of the open wizard page usable across the final Caddy
        # transition. The setup service is absent after the subsequent reboot.
        ${setupApi.capabilityRoutes}
        # A page that lost its capability asks for a new one here.
        handle /setup/api/first-start/resume {
          route {
            ${caddyForwardAuth { }}
            @missingSetupResumeAdmin not header_regexp Remote-Groups ${adminGroupPattern}
            respond @missingSetupResumeAdmin "This page requires a NAS administrator account." 403
            ${setupApi.submissionProxy}
          }
        }
      ''}
      handle /settings/syncthing {
        route {
          ${caddyForwardAuth { }}
          @missingSyncthingSettingsAccess {
            not header_regexp Remote-Groups (^|[|])(application[.]syncthing[.]access|nas_admin)([|]|$)
          }
          respond @missingSyncthingSettingsAccess "Ask a NAS administrator for access to Syncthing settings." 403
          redir * ${cfg.identity.authentikPath}if/flow/nas-user-settings/
        }
      }
      handle /settings* {
        redir * "${cfg.identity.authentikPath}if/user/#/settings"
      }

      # Authentik owns the appliance home page and application launcher.
      handle {
        redir * ${cfg.identity.authentikPath}if/user/ 303
      }
    '';
  };
in
{
  config.services.caddy = {
    enable = true;
    openFirewall = false;
    # The full configuration is loaded from /etc/caddy/caddy_config; without
    # this, Caddy falls back to its TCP admin listener on localhost:2019.
    globalConfig = "admin ${caddyAdminAddress}";
    logFormat = caddyLogFormat;
    extraConfig = builtins.readFile ../../../services/nas_policy/proxy-policy.caddy;
    virtualHosts = lib.mapAttrs' (_: network:
      lib.nameValuePair "${siteHost}:${toString network.door}" (mainSite { inherit (network) console; lan = false; })
    ) overlayNetworks // {
      ${siteHost} = mainSite { console = true; lan = true; };
      # Containers on the sign-in network of V2 come in here (firewallrule.SignInDoor).
      # They get what an application asks Authentik for, and no page of the NAS.
      "${siteHost}:${toString signInDoor}" = {
        logFormat = null;
        extraConfig = ''
          tls internal
          import nas_site_policy
          header -Server
          request_header -Remote-*
          request_header -X-Authentik-*
          ${caddyLog}
          @signIn {
            path ${cfg.identity.authentikPath}application/o/*
            # Caddy matches the cleaned path, but Authentik gets the original one.
            not vars_regexp {http.request.uri.path} (^|/)[.][.]?(/|$)|//
          }
          handle @signIn {
            ${authentikProxy ""}
          }
          handle {
            respond 404
          }
        '';
      };
    } // lib.optionalAttrs cfg.observability.ntfy.enable {
      # ntfy has no sub-path support: its topics and web app need a whole origin.
      # It checks its own credentials, so phones and scripts work without a browser.
      ${lib.removePrefix "https://" ntfyOrigin} = {
        logFormat = null;
        extraConfig = ''
          tls internal
          header {
            -Server
            Strict-Transport-Security "max-age=86400"
            X-Content-Type-Options "nosniff"
            Referrer-Policy "no-referrer"
          }
          ${caddyLog}
          import nas_site_policy
          # Cookies ignore the port, so the browser sends those of the main site too.
          import nas_strip_session
          reverse_proxy 127.0.0.1:${toString cfg.observability.ntfy.port}
        '';
      };
    };
  };
}
