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
  header Cache-Control "no-store"

  ${authentikRoutes { matcher = signInMatcher; }}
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
      ${caddyForwardAuth}
      @missingUnlockApiAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingUnlockApiAdmin 403
      reverse_proxy unix//run/nas-unlock/unlock.sock
    }
  }
  handle /unlock/* {
    route {
      ${caddyForwardAuth}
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

  handle / {
    redir * ${cfg.identity.authentikPath}if/user/ 303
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
      ${caddyForwardAuth}
      @missingSetupApiAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingSetupApiAdmin 403
      ${setupApi.submissionProxy}
    }
  }
  handle /setup/* {
    route {
      ${caddyForwardAuth}
      @missingSetupPageAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingSetupPageAdmin 403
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

  ${authentikRoutes { }}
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
  planPath = "/run/nas-control/plan.json";
  desiredPath = "/var/lib/nas-control/services";
  authorityLockPath = "/var/lib/nas-control/.services.lock";
  historyRepoPath = "${cfg.zfsRoot}/nas-control/config-history.git";
  selectorLockPath = "/run/nas-control/caddy-select.lock";
  renderActive = pkgs.writeShellScript "nas-caddy-select" ''
    set -euo pipefail
    activeCaddyPath="${activeCaddyPath}"
    managedPath="${managedPath}"
    planPath="${planPath}"
    desiredPath="${desiredPath}"
    authorityLockPath="${authorityLockPath}"
    historyRepoPath="${historyRepoPath}"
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
    # A failed reload cannot safely leave other routes in memory, so stop Caddy.
    reload_selected() {
      "$1"
      if ${pkgs.systemd}/bin/systemctl is-active --quiet caddy.service; then
        if ! reload_caddy; then
          ${pkgs.systemd}/bin/systemctl stop --no-block caddy.service
          return 1
        fi
      fi
    }
    generated_is_current() {
      [[ -f "$managedPath" && -f "$planPath" && -e "$desiredPath" ]] || return 1
      local desired_revision head_revision applied_revision
      desired_revision="$(${pkgs.jq}/bin/jq -er \
        '.desiredRevision | select(type == "string" and test("^[0-9a-f]{40}$"))' \
        "$planPath" 2>/dev/null)" || return 1
      head_revision="$(${pkgs.git}/bin/git --git-dir="$historyRepoPath" \
        rev-parse --verify HEAD 2>/dev/null)" || return 1
      applied_revision="$(${pkgs.git}/bin/git --git-dir="$historyRepoPath" \
        rev-parse --verify refs/nas/applied 2>/dev/null)" || return 1
      [[ "$desired_revision" == "$head_revision" && "$desired_revision" == "$applied_revision" ]] || return 1
      ${nasInternal.nasV2}/bin/nas-v2 history \
        --authority "$desiredPath" --repository "$historyRepoPath" --git-bin ${pkgs.git}/bin/git \
        matches --commit "$desired_revision" >/dev/null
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
      if ! ${pkgs.systemd}/bin/systemctl is-active --quiet caddy.service; then
        "$full" && managed_is_valid || select_base
        exit 0
      fi
      "$full" || reload_selected select_base
      # A start of Caddy waits for this unit, and an application can need Caddy
      # to start: its sign-in asks Authentik over the name of the NAS. So only
      # nas-caddy-select-applications waits for the applications, without the lock.
      if (($# == 0)); then
        exec ${pkgs.systemd}/bin/systemctl start --no-block nas-caddy-select-applications.service
      fi
      ${pkgs.util-linux}/bin/flock -u 9
      applied=true
      ${pkgs.systemd}/bin/systemctl start nas-managed-services-reconcile.service || applied=false
      ${pkgs.util-linux}/bin/flock -x 9
      # Another run has selected the pages of a NAS that was locked meanwhile.
      [[ -f ${secretRoot}/ready ]] || exit 0
      if "$applied"; then
        # Share the editor/compiler authority lock while proving and loading the
        # revision so a concurrent desired-state edit cannot race publication.
        exec 8<"$authorityLockPath"
        ${pkgs.util-linux}/bin/flock -x 8
        # The start is synchronous. Bounded checks tolerate atomic publication
        # becoming visible just after systemd reports the oneshot complete.
        for attempt in 1 2 3; do
          if generated_is_current && managed_is_valid; then
            select_full
            if ${pkgs.systemd}/bin/systemctl is-active --quiet caddy.service \
              && ! reload_caddy; then
              reload_selected select_base
              exit 1
            fi
            exit 0
          fi
          ${pkgs.coreutils}/bin/sleep "$attempt"
        done
      fi
      # A desired state that does not apply must not take down the applications
      # that Caddy still serves from the last configuration that did.
      if [[ "$(${pkgs.coreutils}/bin/cat "$activeCaddyPath")" == "$fullImport" ]] && managed_is_valid; then
        echo "The desired state did not apply; the previous application routes stay in use." >&2
        exit 0
      fi
      echo "The application routes are not current; serving only the pages of the NAS." >&2
      reload_selected select_base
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
    description = "Serve the applications as soon as Caddy runs";
    wantedBy = [ "caddy.service" "nas-protected-services.target" ];
    partOf = [ "nas-protected-services.target" ];
    after = [ "caddy.service" ];
    unitConfig.ConditionPathExists = "${secretRoot}/ready";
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
