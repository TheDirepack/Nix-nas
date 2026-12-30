{ config, lib, pkgs, nasInternal, ... }:

# The page /versions, on which users find older versions of their files in the
# snapshots. The route to it belongs to the CopyParty application.
let
  inherit (nasInternal) cfg failureAlert nasPrograms oldVersionsSocket secretRoot shareRoot storageChoiceFile storageDefaults;
  # The kernel mounts a snapshot when somebody looks into it, and unmounts it
  # after some minutes. Until then the dataset could not be locked. A command
  # with "+" still gets a mount namespace of its own, hence the nsenter below.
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
    requires = [ "nas-storage-mount-guard.service" ];
    after = [ "nas-storage-mount-guard.service" "copyparty.service" ];
    unitConfig = {
      AssertPathExists = "${secretRoot}/ready";
      AssertPathIsMountPoint = cfg.storageRoot;
    };
    path = [ config.boot.zfs.package ];
    environment = storageDefaults;
    serviceConfig = {
      EnvironmentFile = "-${storageChoiceFile}";
      ExecStart = "${nasPrograms}/bin/nas-old-versions --socket ${oldVersionsSocket} --copyparty /run/copyparty/http.sock --shares ${shareRoot}";
      ExecStopPost = "-+${pkgs.util-linux}/bin/nsenter --mount=/proc/1/ns/mnt -- ${releaseSnapshots}";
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
