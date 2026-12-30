{ config, lib, pkgs, nasInternal, nasInstallationReadyTestFixture, ... }:

let
  inherit (nasInternal)
    adminGroupPattern
    appliancePages
    authentikOutpostPort
    authentikPort
    authentikRoutes
    caddyForwardAuth
    caddyLog
    cfg
    firstStartWizardStatic
    siteHost
    secretRoot
  ;
  setupApi = import ../internal/setup-api-routes.nix;
  activeCaddyPath = "/run/nas-control/caddy-active.conf";
  inherit (nasInternal) caddyAdminAddress;
  caddyGlobalOptions = ''
{
  admin ${caddyAdminAddress}
  ${caddyLog}
}
${builtins.readFile ../../../services/nas_policy/proxy-policy.caddy}
'';
  caddySiteHeaders = ''
  tls internal
  encode zstd gzip
  import nas_site_policy
  header {
    -Server
    X-Content-Type-Options "nosniff"
    Referrer-Policy "no-referrer"
    Permissions-Policy "camera=(), microphone=(), geolocation=()"
    Cross-Origin-Embedder-Policy "require-corp"
    Cross-Origin-Opener-Policy "same-origin"
    Cross-Origin-Resource-Policy "same-origin"
  }
'';
  # The setup page asks for the same password as the unlock page.
  wizardCsp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
  lockedNotice = pkgs.runCommand "nas-locked-notice" { } ''
    for file in index.html member.html; do
      install -D -m 0444 ${../../../web/locked}/"$file" "$out/share/nas-locked/$file"
    done
  '';
  unlockPage = pkgs.runCommand "nas-unlock-page" { } ''
    for file in index.html unlock.css unlock.js; do
      install -D -m 0444 ${../../../web/unlock}/"$file" "$out/share/nas-unlock/$file"
    done
  '';
  # What a sign-in needs from Authentik while the NAS is locked.
  signInMatcher = let path = cfg.identity.authentikPath; in ''
    # The flow page, its assets, the branding and the stages of the flow.
    path ${path}if/flow/* ${path}static/* ${path}files/media/*
    path ${path}api/v3/flows/executor/* ${path}api/v3/root/config/ ${path}api/v3/core/brands/current/
    path ${path}api/v3/stages/authenticator/duo/*/enrollment_status/ ${path}ws/client/
    # The entries into the sign-in and sign-out flows, and those of the outpost.
    path ${path}flows/-/default/authentication/ ${path}flows/-/default/invalidation/ ${path}flows/-/cancel/
    path ${path}application/o/authorize/ ${path}application/o/*/end-session/
    # Sign-in through another identity provider.
    path ${path}source/oauth/* ${path}source/saml/*
    # Caddy matches the cleaned path, but Authentik gets the original one.
    not vars_regexp {http.request.uri.path} (^|/)[.][.]?(/|$)|//
  '';
  # Completed setup with inactive secrets. Authentik runs on a boot-scoped key
  # so a nas_admin can sign in and submit the KeePass password to
  # nas-unlock-api. Nothing else is proxied: Authentik answers only on the paths
  # that a sign-in needs. If Authentik or the outpost is down, the static notice
  # points to the recovery console.
  lockedCaddyfile = pkgs.writeText "locked-caddyfile" ''
${caddyGlobalOptions}
https://${siteHost} {
${caddySiteHeaders}
  vars authentik_csrf {http.request.header.X-Authentik-Csrf}
  request_header -Remote-*
  request_header -X-Authentik-*
  header Cache-Control "no-store"

  ${authentikRoutes { matcher = signInMatcher; csrf = "header_up X-Authentik-Csrf {vars.authentik_csrf}"; }}
  @authentikOutpost path /outpost.goauthentik.io/*
  handle @authentikOutpost {
    reverse_proxy 127.0.0.1:${toString authentikOutpostPort} {
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
    }
  }
  handle /unlock {
    redir /unlock/ 308
  }
  handle /unlock/api/* {
    route {
      ${caddyForwardAuth { }}
      @missingUnlockApiAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingUnlockApiAdmin 403
      reverse_proxy unix//run/nas-unlock/unlock.sock
    }
  }
  handle /unlock/* {
    route {
      ${caddyForwardAuth { }}
      @missingUnlockPageAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      error @missingUnlockPageAdmin 403
      header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
      uri strip_prefix /unlock
      root * ${unlockPage}/share/nas-unlock
      file_server
    }
  }
  handle {
    redir * /unlock/ 303
  }
  handle_errors 403 {
    header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    root * ${lockedNotice}/share/nas-locked
    rewrite * /member.html
    file_server {
      status 403
      disable_canonical_uris
    }
  }
  handle_errors 502 503 504 {
    header Content-Security-Policy "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    root * ${lockedNotice}/share/nas-locked
    rewrite * /index.html
    file_server {
      status 503
      disable_canonical_uris
    }
  }
}
'';
  setupCaddyfileGen = pkgs.writeShellScript "setup-caddyfile-gen" ''
    cat <<'EOCF'
${caddyGlobalOptions}
https://${siteHost} {
${caddySiteHeaders}
  vars authentik_csrf {http.request.header.X-Authentik-Csrf}
  request_header -Remote-*
  request_header -X-Authentik-*

  handle / {
    redir * /setup/ 303
  }
  # /setup without the slash would make the wizard's relative asset URLs
  # resolve against /, so canonicalise to /setup/ before serving.
  handle /setup {
    redir /setup /setup/ 308
  }
  ${setupApi.capabilityRoutes}
  # The wizard's submission API. Authentik-gated like the page itself.
  handle /setup/api/* {
    route {
      ${caddyForwardAuth { }}
      @missingSetupApiAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingSetupApiAdmin 403
      ${setupApi.submissionProxy}
    }
  }
  handle /setup/* {
    route {
      ${caddyForwardAuth { }}
      @missingSetupPageAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingSetupPageAdmin "This page requires a NAS administrator account." 403
      header Content-Security-Policy ${builtins.toJSON wizardCsp}
      @post method POST
      handle @post {
        redir * /setup/ 303
      }
      uri strip_prefix /setup
      root * ${firstStartWizardStatic}/share/nas-portal-wizard
      file_server
    }
  }

  ${authentikRoutes { csrf = "header_up X-Authentik-Csrf {vars.authentik_csrf}"; }}
  @authentikOutpost path /outpost.goauthentik.io/*
  handle @authentikOutpost {
    reverse_proxy 127.0.0.1:${toString authentikOutpostPort} {
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
    }
  }
  ${(lib.findFirst (page: page.name == "cockpit") null appliancePages).handler}
  handle {
    redir * ${cfg.identity.authentikPath}if/user/ 303
  }
}
EOCF
  '';
  setupCaddyfile = pkgs.runCommand "setup-caddyfile" {
    nativeBuildInputs = [ setupCaddyfileGen ];
  } ''
    ${setupCaddyfileGen} > $out
  '';
  # The full configuration without the routes of the applications, for a NAS
  # that is set up but has nothing applied yet: every network keeps its pages,
  # and a container that starts reaches Authentik.
  baseCaddyfile = pkgs.runCommand "base-caddyfile" { } ''
    ${pkgs.gnused}/bin/sed 's|^import ${managedPath}$|(nas_v2_managed_paths) {\n}|' ${config.services.caddy.configFile} > "$out"
    ${pkgs.gnugrep}/bin/grep -q '^(nas_v2_managed_paths) {$' "$out"
    ! ${pkgs.gnugrep}/bin/grep -F ${managedPath} "$out"
  '';
  fullCaddyImport = "import /etc/caddy/caddy_config";
  caddyPackage = config.services.caddy.package;
  runOptions = "--config ${activeCaddyPath} --adapter caddyfile";
  managedPath = "/run/nas-control/caddy-managed.conf";
  currentLink = "/run/nas-control/current";
  appliedLink = "/run/nas-control/applied";
  authorityLockPath = "/var/lib/nas-control/.services.lock";
  selectorLockPath = "/run/nas-control/caddy-select.lock";
  renderActive = pkgs.writeShellScript "nas-caddy-select" ''
    set -euo pipefail
    activeCaddyPath="${activeCaddyPath}"
    managedPath="${managedPath}"
    currentLink="${currentLink}"
    appliedLink="${appliedLink}"
    authorityLockPath="${authorityLockPath}"
    setupImport="import ${setupCaddyfile}"
    lockedImport="import ${lockedCaddyfile}"
    baseImport="import ${baseCaddyfile}"
    fullImport=${lib.escapeShellArg fullCaddyImport}

    exec 9>${lib.escapeShellArg selectorLockPath}
    ${pkgs.util-linux}/bin/flock -x 9

    write_active() {
      local content="$1"
      local tmp
      tmp="$(${pkgs.coreutils}/bin/mktemp "$activeCaddyPath.XXXXXX")"
      if ! ${pkgs.coreutils}/bin/printf '%s\n' "$content" > "$tmp" \
        || ! ${pkgs.coreutils}/bin/chmod 0644 "$tmp" \
        || ! ${pkgs.coreutils}/bin/mv -f "$tmp" "$activeCaddyPath"; then
        ${pkgs.coreutils}/bin/rm -f "$tmp"
        return 1
      fi
    }
    select_setup() {
      write_active "$setupImport"
    }
    select_base() {
      write_active "$baseImport"
    }
    select_locked() {
      write_active "$lockedImport"
    }
    select_full() {
      write_active "$fullImport"
    }
    reload_caddy() {
      ${caddyPackage}/bin/caddy reload ${runOptions} --force
    }
    caddy_runs() {
      ${pkgs.systemd}/bin/systemctl is-active --quiet caddy.service
    }
    # A failed reload cannot safely leave other routes in memory, so stop Caddy.
    # When a lock ended Caddy during the reload, a stop would cancel the start
    # that brings the unlock page back.
    reload_selected() {
      "$1"
      if caddy_runs && ! reload_caddy; then
        ! caddy_runs || ${pkgs.systemd}/bin/systemctl stop --no-block caddy.service
        return 1
      fi
    }
    # The applications that run are those of the last apply that succeeded. An
    # edit that waits or failed does not take their routes away.
    applied_is_selected() {
      [[ -e "$appliedLink" && "$appliedLink" -ef "$currentLink" ]]
    }
    managed_is_valid() {
      [[ -f "$managedPath" ]] || return 1
      local validation_root tmp status
      validation_root="$(${pkgs.coreutils}/bin/mktemp -d)"
      tmp="$validation_root/Caddyfile"
      if ! ${pkgs.coreutils}/bin/install -d -m 0700 \
        -o ${config.services.caddy.user} -g ${config.services.caddy.group} \
        "$validation_root" "$validation_root/data" "$validation_root/config" \
        || ! ${pkgs.coreutils}/bin/printf '%s\n' "$fullImport" > "$tmp"; then
        ${pkgs.coreutils}/bin/rm -rf "$validation_root"
        return 1
      fi
      status=0
      ${pkgs.util-linux}/bin/runuser -u ${config.services.caddy.user} -- \
        ${pkgs.coreutils}/bin/env \
        XDG_DATA_HOME="$validation_root/data" XDG_CONFIG_HOME="$validation_root/config" \
        ${caddyPackage}/bin/caddy validate --config "$tmp" --adapter caddyfile >/dev/null 2>&1 || status=$?
      ${pkgs.coreutils}/bin/rm -rf "$validation_root"
      return "$status"
    }

    # After setup, a locked appliance exposes only Authentik sign-in and the
    # gated /unlock page; the setup API and Cockpit belong to other modes.
    if [[ -f /var/lib/nas-setup/state.json && ! -f ${secretRoot}/ready ]]; then
      reload_selected select_locked
      exit 0
    fi

    # An unlocked NAS that already serves the full configuration keeps it while
    # the next one is prepared.
    if [[ -f ${secretRoot}/ready && -f /var/lib/nas-setup/state.json ]]; then
      full=false
      [[ "$(${pkgs.coreutils}/bin/cat "$activeCaddyPath" 2>/dev/null || true)" != "$fullImport" ]] || full=true
      if ! caddy_runs; then
        "$full" && managed_is_valid || select_base
        exit 0
      fi
      "$full" || reload_selected select_base
      # A start of Caddy waits for this unit, and an application can need Caddy
      # to start: its sign-in asks Authentik over the name of the NAS. So this
      # run never waits for an apply. Every apply that succeeds queues the other.
      if (($# == 0)); then
        exec ${pkgs.systemd}/bin/systemctl start --no-block nas-caddy-select-applications.service
      fi
      # An apply publishes its generation under this lock, so Caddy cannot load
      # one that is not applied yet. Before the first apply there is no lock.
      if [[ -e "$authorityLockPath" ]]; then
        exec 8<"$authorityLockPath"
        ${pkgs.util-linux}/bin/flock -x 8
      fi
      if applied_is_selected && managed_is_valid; then
        select_full
        # Without --force Caddy keeps an unchanged configuration, and with it the
        # open connections of every application.
        if ! ${caddyPackage}/bin/caddy reload ${runOptions}; then
          reload_selected select_base
          exit 1
        fi
      elif "$full"; then
        # A desired state that does not apply must not take down the applications
        # that Caddy still serves from the last configuration that did.
        echo "The last apply is not selected; the application routes in use stay." >&2
      else
        echo "No apply has succeeded yet; serving only the pages of the NAS." >&2
      fi
      exit 0
    fi
    reload_selected select_setup
  '';
in
{
  systemd.services.caddy.serviceConfig.ExecStart = lib.mkForce [
    ""
    "${caddyPackage}/bin/caddy run ${runOptions}"
  ];
  systemd.services.caddy.serviceConfig.ExecReload = lib.mkForce [
    ""
    "${caddyPackage}/bin/caddy reload ${runOptions} --force"
  ];
  # Caddy waits for open requests before it stops, and the request that unlocks
  # the NAS is always one. End it after four seconds as a normal stop, or each
  # unlock reports a failure. A grace_period would cut uploads at every reload.
  systemd.services.caddy.serviceConfig.ExecStop = pkgs.writeShellScript "caddy-stop" ''
    kill -TERM "$MAINPID" || exit 0
    for _ in {1..40}; do
      kill -0 "$MAINPID" 2>/dev/null || exit 0
      ${pkgs.coreutils}/bin/sleep 0.1
    done
    kill -KILL "$MAINPID" 2>/dev/null || true
  '';
  systemd.services.caddy.serviceConfig.SuccessExitStatus = [ "SIGKILL" ];
  # SIGKILL counts as success now, so on-failure would not restart after one.
  systemd.services.caddy.serviceConfig.Restart = lib.mkForce "always";
  # Caddy's admin API can replace every route, including the root Cockpit
  # bridge. Keep it off TCP loopback, where any local process could reach it.
  systemd.services.caddy.serviceConfig.RuntimeDirectory = "caddy";
  systemd.services.caddy.serviceConfig.RuntimeDirectoryMode = "0700";
  systemd.services.caddy.requires = lib.mkIf (
    cfg.networking.firewall.enable
    && cfg.trustedInterfaces != [ ]
    && !nasInstallationReadyTestFixture
  ) [ "nas-management-network-guard.service" ];
  systemd.services.caddy.after = lib.mkIf (
    cfg.networking.firewall.enable
    && cfg.trustedInterfaces != [ ]
    && !nasInstallationReadyTestFixture
  ) [ "nas-management-network-guard.service" ];

  systemd.services.nas-caddy-select = {
    description = "Select the active Caddy configuration (setup, locked or managed)";
    wantedBy = [ "multi-user.target" ];
    before = [ "caddy.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = false;
      ExecStart = renderActive;
      NoNewPrivileges = true;
      PrivateTmp = true;
      ProtectHome = true;
      ProtectSystem = "strict";
      ReadWritePaths = [ "/run/nas-control" "-${config.services.caddy.logDir}" ];
      UMask = "0022";
    };
  };

  systemd.services.nas-caddy-select-applications = {
    # Not part of the protected target: a rollback can start it while an activation
    # of the secrets waits until every member has stopped. The lock of the script
    # orders it before the run that selects the locked pages.
    description = "Serve the applications of the last apply";
    after = [ "caddy.service" "nas-managed-services-reconcile.service" ];
    unitConfig = {
      ConditionPathExists = [ "${secretRoot}/ready" "/var/lib/nas-setup/state.json" ];
      # A skipped run would leave the applications without routes.
      StartLimitIntervalSec = 0;
    };
    serviceConfig = config.systemd.services.nas-caddy-select.serviceConfig // {
      ExecStart = "${renderActive} applications";
    };
  };

  systemd.paths.nas-caddy-select = {
    description = "Rebuild the active Caddy config when secret activation changes";
    wantedBy = [ "multi-user.target" ];
    pathConfig = {
      PathChanged = [
        "${secretRoot}/ready"
        "/var/lib/nas-setup/state.json"
        "/run/nas-control/caddy-managed.conf"
      ];
      Unit = "nas-caddy-select.service";
    };
  };
}
