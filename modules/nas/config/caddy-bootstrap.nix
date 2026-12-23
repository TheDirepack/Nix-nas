{ config, lib, pkgs, nasInternal, nasInstallationReadyTestFixture, ... }:

let
  inherit (nasInternal)
    authentikOutpostPort
    authentikPort
    authentikCsp
    authentikCookieHeaders
    caddyForwardAuth
    cfg
    firstRunWizardStatic
    siteHost
    secretRoot
  ;
  authentikPathNoSlash = lib.removeSuffix "/" cfg.identity.authentikPath;
  activeCaddyPath = "/run/nas-control/caddy-active.conf";
  inherit (nasInternal) caddyAdminAddress;
  caddyGlobalOptions = ''
{
  admin ${caddyAdminAddress}
  log {
    output file ${config.services.caddy.logDir}/access.log {
      mode 0640
      roll_size 100MiB
      roll_keep 10
      roll_keep_for 720h
    }
    format json
  }
}
'';
  caddySiteHeaders = ''
  tls internal
  encode zstd gzip
  ${builtins.readFile ../../../services/nas_policy/proxy-probes.caddy}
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
  lockedNotice = pkgs.runCommand "nas-locked-notice" { } ''
    install -D -m 0444 ${../../../web/locked/index.html} "$out/share/nas-locked/index.html"
  '';
  unlockPage = pkgs.runCommand "nas-unlock-page" { } ''
    for file in index.html unlock.css unlock.js; do
      install -D -m 0444 ${../../../web/unlock}/"$file" "$out/share/nas-unlock/$file"
    done
  '';
  # Authentik joins group names with "|" and nothing else.
  adminGroupPattern = "(^|[|])nas_admin([|]|$)";
  # Completed setup with inactive secrets. Authentik runs on a boot-scoped key
  # so a nas_admin can sign in and submit the KeePass password to
  # nas-unlock-api. Nothing else is proxied; the user and admin interfaces are
  # withheld until KeePass is active. If Authentik or the outpost is down, the
  # static notice points to the recovery console.
  lockedCaddyfile = pkgs.writeText "locked-caddyfile" ''
${caddyGlobalOptions}
https://${siteHost} {
${caddySiteHeaders}
  header Cache-Control "no-store"

  handle ${authentikPathNoSlash} {
    redir * ${cfg.identity.authentikPath}
  }
  @authentikInterfaces path ${cfg.identity.authentikPath}if/admin* ${cfg.identity.authentikPath}if/user*
  handle @authentikInterfaces {
    redir * /unlock/ 303
  }
  @authentikUi path ${cfg.identity.authentikPath}*
  handle @authentikUi {
    header ?Content-Security-Policy ${builtins.toJSON authentikCsp}
    reverse_proxy 127.0.0.1:${toString authentikPort} {
      ${authentikCookieHeaders}
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
  @authentikFlows path /flows/*
  handle @authentikFlows {
    uri replace /flows ${cfg.identity.authentikPath}flows
    header ?Content-Security-Policy ${builtins.toJSON authentikCsp}
    reverse_proxy 127.0.0.1:${toString authentikPort} {
      ${authentikCookieHeaders}
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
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
      respond @missingUnlockPageAdmin 403
      header Content-Security-Policy "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
      uri strip_prefix /unlock
      root * ${unlockPage}/share/nas-unlock
      file_server
    }
  }
  handle {
    redir * /unlock/ 303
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
  bootstrapCaddyfileGen = pkgs.writeShellScript "bootstrap-caddyfile-gen" ''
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
  # Rebuilding Authentik invalidates the temporary session while the detached
  # job is still running. Job status and completed-job reboot authenticate
  # with a server-issued header capability, never a job id in the URL, so the
  # capability never reaches proxy logs. Submission and resume stay
  # Authentik-gated through the route below.
  # The socket path must match nas-setup-api.service (application-services.nix).
  handle /setup/api/first-start/job {
    reverse_proxy unix//run/nas-setup-api/setup.sock
  }
  handle /setup/api/reboot {
    reverse_proxy unix//run/nas-setup-api/setup.sock
  }
  # The wizard's submission API. Authentik-gated like the page itself; the
  # socket path must match nas-setup-api.service (application-services.nix).
  handle /setup/api/* {
    route {
      ${caddyForwardAuth}
      # Setup retires its Authentik application before the final V2 transition;
      # a later bootstrap fallback must still enforce appliance administration.
      @missingSetupApiAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingSetupApiAdmin 403
      reverse_proxy unix//run/nas-setup-api/setup.sock
    }
  }
  handle /setup/* {
    route {
      ${caddyForwardAuth}
      @missingSetupPageAdmin not header_regexp Remote-Groups ${adminGroupPattern}
      respond @missingSetupPageAdmin 403
      @post method POST
      handle @post {
        redir * /setup/ 303
      }
      uri strip_prefix /setup
      root * ${firstRunWizardStatic}/share/nas-portal-wizard
      file_server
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
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
  @authentikFlows path /flows/*
  handle @authentikFlows {
    uri replace /flows ${cfg.identity.authentikPath}flows
    header ?Content-Security-Policy ${builtins.toJSON authentikCsp}
    reverse_proxy 127.0.0.1:${toString authentikPort} {
      ${authentikCookieHeaders}
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-For {remote_host}
    }
  }
  @authentikOutpost path /outpost.goauthentik.io/*
  handle @authentikOutpost {
    reverse_proxy 127.0.0.1:${toString authentikOutpostPort} {
      header_up Host {http.request.host}
      header_up X-Forwarded-Proto https
    }
  }
  @cockpit path /cockpit /cockpit/*
  handle @cockpit {
    route {
      ${caddyForwardAuth}
      # Match V2's case-sensitive grants; similarly named Authentik groups
      # must not gain console authority during bootstrap or fallback.
      @missingCockpitAdmin not header_regexp Remote-Groups (^|[|])(application[.]cockpit[.]admin|nas_admin)([|]|$)
      respond @missingCockpitAdmin 403
      reverse_proxy unix//run/nas-cockpit-sso/ws.sock {
        # Must match identityStreamLimit in go/cmd/nas-v2/caddy.go.
        stream_timeout 8h
        header_up X-Forwarded-Proto https
        header_up X-Forwarded-Prefix /cockpit
      }
    }
  }

  handle {
    redir * ${cfg.identity.authentikPath}if/user/ 303
  }
}
EOCF
  '';
  bootstrapCaddyfile = pkgs.runCommand "bootstrap-caddyfile" {
    nativeBuildInputs = [ bootstrapCaddyfileGen ];
  } ''
    ${bootstrapCaddyfileGen} > $out
  '';
  fullCaddyImport = "import /etc/caddy/caddy_config";
  caddyPackage = config.services.caddy.package;
  runOptions = "--config ${activeCaddyPath} --adapter caddyfile";
  managedPath = "/run/nas-control/caddy-managed.conf";
  planPath = "/run/nas-control/plan.json";
  desiredPath = "/var/lib/nas-control/services";
  authorityLockPath = "/var/lib/nas-control/.services.lock";
  historyRepoPath = "${cfg.zfsRoot}/nas-control/config-history.git";
  selectorLockPath = "/run/nas-control/caddy-bootstrap.lock";
  renderActive = pkgs.writeShellScript "nas-caddy-bootstrap-select" ''
    set -euo pipefail
    activeCaddyPath="${activeCaddyPath}"
    managedPath="${managedPath}"
    planPath="${planPath}"
    desiredPath="${desiredPath}"
    authorityLockPath="${authorityLockPath}"
    historyRepoPath="${historyRepoPath}"
    bootstrapImport="import ${bootstrapCaddyfile}"
    lockedImport="import ${lockedCaddyfile}"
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
    select_bootstrap() {
      write_active "$bootstrapImport"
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
    reload_bootstrap() {
      reload_selected select_bootstrap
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
    # the next one is prepared; every other state starts from bootstrap.
    if [[ -f ${secretRoot}/ready && -f /var/lib/nas-setup/state.json ]]; then
      [[ "$(${pkgs.coreutils}/bin/cat "$activeCaddyPath" 2>/dev/null || true)" == "$fullImport" ]] || reload_bootstrap
      if ${pkgs.systemd}/bin/systemctl start nas-managed-services-reconcile.service; then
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
              reload_bootstrap
              exit 1
            fi
            exit 0
          fi
          ${pkgs.coreutils}/bin/sleep "$attempt"
        done
      fi
      echo "The application routes are not current; serving only the sign-in routes." >&2
    fi
    reload_bootstrap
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

  systemd.services.nas-caddy-bootstrap = {
    description = "Select the active Caddy configuration (bootstrap vs full)";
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

  systemd.paths.nas-caddy-bootstrap = {
    description = "Rebuild the active Caddy config when secret activation changes";
    wantedBy = [ "multi-user.target" ];
    pathConfig = {
      PathChanged = [
        "${secretRoot}/ready"
        "/var/lib/nas-setup/state.json"
        "/run/nas-control/caddy-managed.conf"
      ];
      Unit = "nas-caddy-bootstrap.service";
    };
  };
}
