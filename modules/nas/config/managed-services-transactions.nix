{ config, lib, pkgs, nasInternal, ... }:

let
  cfg = config.nas;
  storageControlRoot = "${cfg.storageRoot}/nas-control";
  desiredPath = "/var/lib/nas-control/services";
  effectivePath = "/run/nas-control/effective.json";
  planPath = "/run/nas-control/plan.json";
  reconcilePendingPath = "/run/nas-control/reconcile.pending";
  caddyActivePath = "/run/nas-control/caddy-active.conf";
  historyRepoPath = "${storageControlRoot}/config-history.git";
  systemdProjectionPath = "/run/nas-control/systemd";
  systemdManifestPath = "${systemdProjectionPath}/manifest.json";
  systemdStatePath = "/run/nas-control/systemd-reconciled.json";
  budgetFile = "/run/nas-control/apply-budget.json";
  currentLink = "/run/nas-control/current";
  appliedLink = "/run/nas-control/applied";
  appliedBeforeLink = "/run/nas-control/applied-before";
  settledLink = "/run/nas-control/settled";
  guardStateDir = "/run/nas-control/rollback-guard";
  guardCurrentFile = "${guardStateDir}/current-guard-unit";
  newerEditFile = "${guardStateDir}/newer-edit";
  firewalldProjectionPath = "/run/nas-control/firewalld";
  firewalldManifestPath = "${firewalldProjectionPath}/manifest.json";
  quadletRuntimePath = "/run/containers/systemd";
  networkingEnabled = cfg.networking.enable;
  firewalldEnabled = cfg.networking.enable && cfg.networking.firewall.enable;
  firewalldPackage = config.services.firewalld.package;
  caddyPackage = config.services.caddy.package;
  historyArgs = [
    "${nasInternal.nasPrograms}/bin/nas-v2"
    "history"
    "--authority"
    desiredPath
    "--repository"
    historyRepoPath
    "--git-bin"
    "${pkgs.git}/bin/git"
  ];
  nmstateArgs = [
    "${nasInternal.nasPrograms}/bin/nas-v2"
    "nmstate-reconcile"
    "--effective"
    effectivePath
    "--manifest"
    systemdManifestPath
    "--nmstatectl"
    "${pkgs.nmstate}/bin/nmstatectl"
  ] ++ lib.optionals (cfg.networking.applicationVlanParent != null) [
    "--vlan-parent"
    cfg.networking.applicationVlanParent
  ];
  statelessFirewalldArgs = [
    "${nasInternal.nasPrograms}/bin/nas-v2"
    "firewalld-reconcile"
    "--manifest"
    firewalldManifestPath
    "--firewall-cmd"
    "${firewalldPackage}/bin/firewall-cmd"
    "--firewall-offline-cmd"
    "${firewalldPackage}/bin/firewall-offline-cmd"
    "--config-root"
    "/var/lib/nas-firewall/firewalld"
    "--lan-zone"
    cfg.networking.firewall.zone
    "--platform"
    "/etc/nas-control/platform-capabilities.json"
  ];
  systemdReconcileArgs = [
    "${nasInternal.nasPrograms}/bin/nas-v2"
    "systemd-reconcile"
    "--manifest"
    systemdManifestPath
    "--projection-root"
    systemdProjectionPath
    "--systemd-runtime-dir"
    "/run/systemd/system"
    "--quadlet-runtime-dir"
    quadletRuntimePath
    "--state"
    systemdStatePath
    "--systemctl"
    "${pkgs.systemd}/bin/systemctl"
  ];
  rollbackToApplied = pkgs.writeShellScript "nas-v2-rollback-to-applied" ''
    set -euo pipefail

    # An edit that arrived during the failed apply must survive it. The marker
    # goes, because the path unit would start the apply again during the rollback.
    if [ -e ${lib.escapeShellArg reconcilePendingPath} ]; then
      ${pkgs.coreutils}/bin/mv -f ${lib.escapeShellArg reconcilePendingPath} ${lib.escapeShellArg newerEditFile}
    fi

    # If the timer fired because reconciliation wedged, stop the owning unit
    # first so it cannot keep mutating runtime projections during rollback.
    ${pkgs.systemd}/bin/systemctl stop nas-managed-services-reconcile.service >/dev/null 2>&1 || true
    ${pkgs.systemd}/bin/systemctl stop 'nas-v2-apply-rollback-*.timer' >/dev/null 2>&1 || true

    # The plan of the failed apply is reached through the link that the next step
    # moves. If compilation failed before plan.json was materialized, HEAD is the
    # revision recorded under the authority lock.
    failed_head=""
    if [ -r ${lib.escapeShellArg planPath} ]; then
      failed_head="$(${pkgs.jq}/bin/jq -er '.desiredRevision | select(type == "string" and length > 0)' ${lib.escapeShellArg planPath} 2>/dev/null || true)"
    fi

    if [ -e ${lib.escapeShellArg appliedBeforeLink} ]; then
      ${pkgs.coreutils}/bin/mv -fT ${lib.escapeShellArg appliedBeforeLink} ${lib.escapeShellArg appliedLink}
    elif [ -L ${lib.escapeShellArg appliedBeforeLink} ]; then
      ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg appliedLink} ${lib.escapeShellArg appliedBeforeLink}
    fi

    # The generated files go back before the desired state: status, portal, backup and identity
    # must describe what runs, whatever becomes of the desired state.
    if [ -L ${lib.escapeShellArg appliedLink} ]; then
      ${nasInternal.nasPrograms}/bin/nas-v2 generation select \
        --path ${lib.escapeShellArg appliedLink} --current ${lib.escapeShellArg currentLink} >/dev/null
      # An apply that failed before it published has only removed this link.
      ${pkgs.coreutils}/bin/ln -sfn ${lib.escapeShellArg "${currentLink}/plan.json"} ${lib.escapeShellArg planPath}
      # The failed apply can have kept the applications of this state from Caddy.
      ${pkgs.systemd}/bin/systemctl restart --no-block nas-caddy-select-applications.service || true
    fi

    if [ -z "$failed_head" ]; then
      failed_head="$(${pkgs.git}/bin/git \
        --git-dir=${lib.escapeShellArg historyRepoPath} \
        --work-tree=${lib.escapeShellArg (builtins.dirOf desiredPath)} \
        rev-parse --verify HEAD 2>/dev/null || true)"
    fi

    restore_args=(${lib.escapeShellArgs historyArgs} restore-applied)
    if [ -n "$failed_head" ]; then
      restore_args+=(--failed-commit "$failed_head")
    fi

    # An edit that does not compile has no revision; its digest tells it apart
    # from a newer edit.
    attempted="$(${pkgs.jq}/bin/jq -r '.desiredSha256 // empty' ${lib.escapeShellArg budgetFile} 2>/dev/null || true)"
    if [ -n "$attempted" ]; then
      restore_args+=(--attempted "$attempted")
    fi

    # A missing applied revision is an unsafe history state, not a reason to
    # guess at native cleanup: fail and leave all state untouched.
    outcome="$("''${restore_args[@]}")"
    printf '%s\n' "$outcome"
    # An update that was killed does not release its application.
    ${pkgs.coreutils}/bin/rm -f /run/nas-control/held/*
    # The state before the failed apply is back, so an apply no longer has to wait.
    ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg guardCurrentFile}
    # Restored state needs reprojection and a newer edit its own transaction. The
    # marker waits for a lock or a new activation of the secrets: both stop the
    # apply too, and another one would start again what they stop.
    if [ -e ${lib.escapeShellArg newerEditFile} ] \
      || [ "$(${pkgs.jq}/bin/jq -r .retry <<<"$outcome")" = true ]; then
      ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg newerEditFile}
      ${pkgs.systemd}/bin/systemctl start --no-block nas-managed-services-source-dirty.service
    fi
  '';
  clearGuardCurrent = pkgs.writeShellScript "nas-v2-clear-current-guard" ''
    set -euo pipefail
    guard_file=${lib.escapeShellArg guardCurrentFile}
    exec 9>"$guard_file.lock"
    ${pkgs.util-linux}/bin/flock -x 9
    if [ -r "$guard_file" ] && [ "$(${pkgs.coreutils}/bin/cat "$guard_file")" = "$1" ]; then
      ${pkgs.coreutils}/bin/rm -f "$guard_file"
    fi
  '';
  rollbackWithGuard = pkgs.writeShellScript "nas-v2-rollback-with-guard" ''
    set -euo pipefail
    guard_file=${lib.escapeShellArg guardCurrentFile}
    guard_unit=""
    if [ -r "$guard_file" ]; then
      guard_unit="$(${pkgs.util-linux}/bin/flock -s "$guard_file.lock" ${pkgs.coreutils}/bin/cat "$guard_file" 2>/dev/null || true)"
    fi
    # The timer can have rolled the failed apply back already. Then the file was
    # gone, or a later apply that runs now has written its own guard to it.
    running="$(${pkgs.systemd}/bin/systemctl show --property=ActiveState --property=InvocationID nas-managed-services-reconcile.service)"
    if [[ -z "$guard_unit" ]] || [[ "$running" == *ActiveState=activating* \
      && "$running" == *"InvocationID=''${guard_unit#nas-v2-apply-rollback-}"* ]]; then
      echo "The failed apply has already been rolled back." >&2
      exit 0
    fi
    # The apply has failed, so one that is queued or runs now is for a newer
    # edit. The rollback stops it.
    if [ -n "$(${pkgs.systemd}/bin/systemctl show --property=Job --value nas-managed-services-reconcile.service)" ]; then
      ${pkgs.coreutils}/bin/touch ${lib.escapeShellArg newerEditFile}
    fi
    recovery_timeout=600
    if [ -r ${lib.escapeShellArg budgetFile} ]; then
      if observed_timeout="$(${pkgs.jq}/bin/jq -er '.transactionSeconds | select(type == "number" and . >= 0 and floor == .) | . + 30 | if . < 600 then 600 else . end' ${lib.escapeShellArg budgetFile} 2>/dev/null)" \
        && [[ "$observed_timeout" =~ ^[0-9]+$ ]]; then
        recovery_timeout="$observed_timeout"
      fi
    fi
    if ${nasInternal.nasPrograms}/bin/nas-v2 guard \
      --state-dir ${lib.escapeShellArg guardStateDir} \
      --systemctl ${lib.escapeShellArg "${pkgs.systemd}/bin/systemctl"} \
      --unit "$guard_unit" \
      fired --recovery-hook --rollback-timeout "$recovery_timeout" -- ${rollbackToApplied}; then
      ${clearGuardCurrent} "$guard_unit"
      exit 0
    else
      status=$?
      # The timer can have been first. Then its rollback removes the file.
      ${pkgs.systemd}/bin/systemctl is-active --quiet 'nas-v2-apply-rollback-*.service' \
        || ${clearGuardCurrent} "$guard_unit"
      exit $status
    fi
  '';
  guardUnitShell = ''
    guard_suffix="$(printf '%s' "$INVOCATION_ID" | ${pkgs.coreutils}/bin/tr -d '-' | ${pkgs.coreutils}/bin/cut -c1-12)"
    test -n "$guard_suffix"
    guard_unit="nas-v2-apply-rollback-$guard_suffix"
  '';
in
{
  config = {
    systemd.tmpfiles.rules = [
      "d ${guardStateDir} 0755 root root -"
    ];
    # The compiler records the exact desired revision while holding the same
    # authority lock used to parse the desired state. These environment variables
    # opt the production entry point into that history transaction.
    systemd.services.nas-managed-services-reconcile.environment.NAS_V2_HISTORY_REPOSITORY = historyRepoPath;
    systemd.services.nas-managed-services-reconcile.environment.NAS_V2_GIT_BIN = "${pkgs.git}/bin/git";
    systemd.services.nas-managed-services-reconcile.environment.NAS_V2_APPLY_BUDGET = budgetFile;

    # The pending marker for application sources. Its content keeps ack-pending
    # from clearing it: a source is not part of the desired revision.
    systemd.services.nas-managed-services-source-dirty = {
      description = "Queue Managed Services V2 reconciliation after a source change";
      # An upload can trigger this many times in a row.
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.util-linux}/bin/flock -x /run/lock/nas-secrets.lock ${pkgs.bash}/bin/bash -c 'if test -e ${nasInternal.secretRoot}/ready; then echo source > ${reconcilePendingPath}; fi'";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/run/nas-control" "/run/lock" ];
      };
    };

    # Convert edge-triggered desired-state notifications into a level-triggered
    # pending marker. systemd.path rechecks PathExists when the oneshot exits,
    # so an edit that arrives while reconciliation is active cannot be lost.
    systemd.services.nas-managed-services-dirty = {
      description = "Queue Managed Services V2 desired-state reconciliation";
      serviceConfig = {
        Type = "oneshot";
        # ConditionPathExists is evaluated before ExecStart, so readiness can
        # disappear between the gate and the touch. Recheck readiness under the
        # same exclusive lock the secret transaction holds so a start cannot
        # write reconcile.pending after readiness is removed.
        ExecStart = "${pkgs.util-linux}/bin/flock -x /run/lock/nas-secrets.lock ${pkgs.bash}/bin/bash -c 'if test -e ${nasInternal.secretRoot}/ready; then exec ${pkgs.coreutils}/bin/touch ${reconcilePendingPath}; fi'";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/run/nas-control" "/run/lock" ];
      };
    };
    systemd.paths.nas-managed-services-dirty = {
      description = "Notice Managed Services V2 desired-state changes";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      pathConfig = {
        PathChanged = desiredPath;
        Unit = "nas-managed-services-dirty.service";
      };
    };
    systemd.paths.nas-managed-services-reconcile = {
      description = "Start the queued Managed Services V2 reconciliation";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      pathConfig = {
        PathExists = reconcilePendingPath;
        Unit = "nas-managed-services-reconcile.service";
      };
    };

    # An interrupted apply first restores the units that it changed.
    systemd.services.nas-managed-services-reconcile.serviceConfig.TimeoutStopSec = "10min";

    # Arm rollback before compilation. Remove the previous plan and budget first
    # so a compile failure cannot accidentally identify an older invocation as
    # the failed revision. The pending marker goes too, whatever the outcome:
    # this run reads everything that was written before it, and an edit that
    # arrives from now on writes a new marker. A marker that outlived a failure
    # would start this unit again at once, until systemd gives up on the path.
    systemd.services.nas-managed-services-reconcile.preStart = lib.mkBefore ''
      # The rollback of a killed run needs what this script removes. systemd queues
      # it before this run can start. The rollback stops this run, or removes the
      # file before it starts its own.
      while [ -e ${lib.escapeShellArg guardCurrentFile} ] && {
        ${pkgs.systemd}/bin/systemctl list-jobs --plain --no-legend | ${pkgs.gnugrep}/bin/grep -q nas-v2-apply- \
          || ${pkgs.systemd}/bin/systemctl is-active --quiet 'nas-v2-apply-rollback-*.service'
      }; do
        ${pkgs.coreutils}/bin/sleep 1
      done
      ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg planPath} ${lib.escapeShellArg budgetFile} \
        ${lib.escapeShellArg reconcilePendingPath}
      # Establish a real pre-mutation applied revision before the guard can
      # observe a first-boot failure. The apply repeats this check
      # under the authority lock before committing the desired revision.
      ${lib.escapeShellArgs historyArgs} bootstrap
      # An older rollback target belongs to a run that already succeeded.
      ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg appliedBeforeLink}
      ${lib.escapeShellArgs historyArgs} clear-previous-applied
      ${guardUnitShell}
      ${pkgs.coreutils}/bin/mkdir -p ${lib.escapeShellArg guardStateDir}
      ${nasInternal.nasPrograms}/bin/nas-v2 apply-budget \
        --desired ${lib.escapeShellArg desiredPath} \
        --state ${lib.escapeShellArg systemdStatePath} \
        --output ${lib.escapeShellArg budgetFile}
      guard_timeout="$(${pkgs.jq}/bin/jq -er '.transactionSeconds' ${lib.escapeShellArg budgetFile})"
      (
        ${pkgs.util-linux}/bin/flock -x 9
        ${pkgs.coreutils}/bin/printf '%s' "$guard_unit" > ${lib.escapeShellArg guardCurrentFile}
      ) 9>${lib.escapeShellArg "${guardCurrentFile}.lock"}
      # A run that failed together with its rollback left its timer armed.
      ${pkgs.systemd}/bin/systemctl stop 'nas-v2-apply-rollback-*.timer' >/dev/null 2>&1 || true
      ${nasInternal.nasPrograms}/bin/nas-v2 guard \
        --unit "$guard_unit" \
        --systemctl ${lib.escapeShellArg "${pkgs.systemd}/bin/systemctl"} \
        --state-dir ${lib.escapeShellArg guardStateDir} \
        arm \
        --timeout "$guard_timeout" \
        --systemd-run ${lib.escapeShellArg "${pkgs.systemd}/bin/systemd-run"} \
        -- ${rollbackToApplied}
    '';

    # A normal failure gets the same rollback immediately; the transient timer
    # remains the crash/deadlock fallback when systemd never reaches OnFailure.
    # The failed unit claims the durable guard so the later timer firing
    # observes the terminal outcome instead of duplicating rollback.
    systemd.services.nas-managed-services-reconcile.onFailure = lib.mkAfter [
      "nas-v2-apply-failed.service"
    ];
    systemd.services.nas-v2-apply-failed = {
      description = "Restore the last applied Managed Services V2 desired state";
      # Dependency failure before preStart is not a failed apply transaction.
      unitConfig.ConditionPathExists = guardCurrentFile;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = rollbackWithGuard;
      };
    };

    # Native subsystem projections participate in one guarded finite apply.
    # nmstate owns host VLAN/VRF state, firewalld owns its permanent policy
    # objects, nftables filters the connections between applications,
    # systemd/Quadlet own process/container activation, and Caddy's own Admin API
    # transaction owns live route replacement.
    systemd.services.nas-managed-services-reconcile.postStart = ''
      set -euo pipefail

      # Pin success to the revision that was compiled, not whatever Git HEAD
      # might become after the compiler releases the authority lock.
      desired_head="$(${pkgs.jq}/bin/jq -er '.desiredRevision | select(type == "string" and length > 0)' ${lib.escapeShellArg planPath})"

      ${lib.optionalString networkingEnabled ''
      ${lib.escapeShellArgs nmstateArgs}
      ''}
      ${lib.optionalString firewalldEnabled ''
      ${lib.escapeShellArgs statelessFirewalldArgs}
      # Before the containers: a connection that is gone closes first, and a
      # new network never runs without its rules.
      ${pkgs.nftables}/bin/nft --file ${lib.escapeShellArg "${firewalldProjectionPath}/connections.nft"}
      ''}
      ${pkgs.systemd}/bin/systemctl start nas-managed-services-sign-in-prepare.service \
        || echo "Authentik has no entry for the new applications yet. One that needs it to start will fail." >&2
      if ${pkgs.jq}/bin/jq -e '.derived.signIns | any(.sso == "ldap")' /run/nas-control/current/effective.json >/dev/null; then
        ${pkgs.systemd}/bin/systemctl start --no-block nas-authentik-ldap-outpost.service \
          || echo "The Authentik LDAP outpost did not start." >&2
      fi
      if ${pkgs.jq}/bin/jq -e '.derived.signIns | any(.sso == "proxy-basic")' /run/nas-control/current/effective.json >/dev/null; then
        ${pkgs.systemd}/bin/systemctl start --no-block nas-authentik-proxy-basic-outpost.service \
          || echo "The Authentik proxy-basic outpost did not start." >&2
      fi
      ${lib.escapeShellArgs systemdReconcileArgs}

      # When Caddy is already running, load the complete current active config
      # directly through Caddy's native Admin API client. If Caddy has not
      # started yet (before setup), it will read the newly generated import when it
      # starts, so no deferred V2 reload unit is necessary.
      if ${pkgs.systemd}/bin/systemctl is-active --quiet caddy.service; then
        # Without --force Caddy keeps an unchanged configuration, and with it
        # the open connections of every application.
        ${caddyPackage}/bin/caddy reload \
          --config ${lib.escapeShellArg caddyActivePath} \
          --adapter caddyfile
      fi

      ${lib.escapeShellArgs historyArgs} mark-applied --commit "$desired_head"

      # Clear the level-triggered marker only while the authority lock proves
      # the worktree still equals this exact compiled commit. A mid-apply edit
      # leaves the marker present and queues exactly one follow-up run.
      ${lib.escapeShellArgs historyArgs} ack-pending \
        --commit "$desired_head" \
        --pending ${lib.escapeShellArg reconcilePendingPath}

      # While the guard is armed, so that a failure still rolls back. The rollback
      # then finds the generation before this one in the other link, also after
      # it killed this script.
      if [ -L ${lib.escapeShellArg appliedLink} ]; then
        ${pkgs.coreutils}/bin/cp -Pf --remove-destination ${lib.escapeShellArg appliedLink} ${lib.escapeShellArg appliedBeforeLink}
      else
        # The first apply after a boot has no earlier generation.
        ${pkgs.coreutils}/bin/ln -sfn none ${lib.escapeShellArg appliedBeforeLink}
      fi
      ${nasInternal.nasPrograms}/bin/nas-v2 generation select \
        --path ${lib.escapeShellArg currentLink} --current ${lib.escapeShellArg appliedLink} >/dev/null

      ${guardUnitShell}
      ${nasInternal.nasPrograms}/bin/nas-v2 guard \
        --unit "$guard_unit" \
        --systemctl ${lib.escapeShellArg "${pkgs.systemd}/bin/systemctl"} \
        --state-dir ${lib.escapeShellArg guardStateDir} \
        cancel
      ${pkgs.coreutils}/bin/rm -f /run/nas-control/held/*
      ${nasInternal.nasPrograms}/bin/nas-v2 generation select \
        --path ${lib.escapeShellArg appliedLink} --current ${lib.escapeShellArg settledLink} >/dev/null
      # Identity follows the settled generation, which no rollback can take back:
      # an edit that fails must not delete the groups of an application, because
      # the rollback cannot bring their members back. A path unit does not notice
      # that a link to a directory is replaced. This job waits for the end of the
      # apply.
      ${pkgs.systemd}/bin/systemctl start --no-block nas-managed-services-authentik-reconcile.service \
        || echo "Authentik was not told about this apply." >&2
      # A restart, because a start is lost while an earlier run still looks at the
      # apply before this one.
      ${pkgs.systemd}/bin/systemctl restart --no-block nas-caddy-select-applications.service \
        || echo "The application routes were not selected." >&2
      if ! ${pkgs.jq}/bin/jq -e '.derived.signIns | any(.sso == "ldap")' /run/nas-control/settled/effective.json >/dev/null; then
        ${pkgs.systemd}/bin/systemctl stop nas-authentik-ldap-outpost.service || true
      fi
      if ! ${pkgs.jq}/bin/jq -e '.derived.signIns | any(.sso == "proxy-basic")' /run/nas-control/settled/effective.json >/dev/null; then
        ${pkgs.systemd}/bin/systemctl stop nas-authentik-proxy-basic-outpost.service || true
      fi
      ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg appliedBeforeLink}
      ${clearGuardCurrent} "$guard_unit"
      ${lib.escapeShellArgs historyArgs} clear-previous-applied
    '';
  };
}
