{ config, lib, pkgs, nasInternal, ... }:

# The page /versions, on which users find older versions of their files in the
# snapshots. The route to it belongs to the CopyParty application.
let
  inherit (nasInternal) cfg failureAlert nasControl oldVersionsSocket secretRoot shareRoot;
  # The kernel mounts a snapshot when somebody looks into it, and unmounts it
  # after some minutes. Until then the dataset could not be locked.
  releaseSnapshots = pkgs.writeShellScript "nas-old-versions-release" ''
    ${pkgs.util-linux}/bin/findmnt --raw --noheadings --types zfs --output TARGET | while read -r target; do
      if [[ "$target" == */.zfs/snapshot/* ]]; then
        ${pkgs.util-linux}/bin/umount -- "$(printf '%b' "$target")" || true
      fi
    done
  '';
in
{
  config.systemd.services.nas-old-versions = {
    description = "Previous versions of files in the shares";
    onFailure = failureAlert;
    wantedBy = [ "nas-protected-services.target" ];
    partOf = [ "nas-protected-services.target" ];
    requires = [ "nas-zfs-mount-guard.service" ];
    after = [ "nas-zfs-mount-guard.service" "copyparty.service" ];
    unitConfig = {
      AssertPathExists = "${secretRoot}/ready";
      AssertPathIsMountPoint = cfg.zfsRoot;
    };
    path = [ config.boot.zfs.package ];
    serviceConfig = {
      ExecStart = "${nasControl}/bin/nas-old-versions --socket ${oldVersionsSocket} --copyparty /run/copyparty/http.sock --shares ${shareRoot}";
      ExecStopPost = "-+${releaseSnapshots}";
      Restart = "on-failure";
      RestartSec = "5s";
      # The files belong to this user, and Caddy is in the group.
      User = "copyparty";
      Group = "copyparty";
      RuntimeDirectory = "nas-old-versions";
      RuntimeDirectoryMode = "0750";
      UMask = "0007";

      CapabilityBoundingSet = "";
      # It lists the snapshots.
      DeviceAllow = [ "/dev/zfs rw" ];
      DevicePolicy = "closed";
      InaccessiblePaths = [ "-/run/nas-secret-runtime" ];
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      NoNewPrivileges = true;
      PrivateNetwork = true;
      PrivateTmp = true;
      ProtectClock = true;
      ProtectControlGroups = true;
      ProtectHome = true;
      ProtectHostname = true;
      ProtectKernelLogs = true;
      ProtectKernelModules = true;
      ProtectKernelTunables = true;
      ProtectSystem = "strict";
      RestrictAddressFamilies = [ "AF_UNIX" ];
      RestrictNamespaces = true;
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      SystemCallArchitectures = "native";
    };
  };
}
