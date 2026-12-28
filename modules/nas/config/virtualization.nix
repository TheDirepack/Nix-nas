{ config, lib, pkgs, nasInternal, ... }:

let
  inherit (nasInternal)
    cfg
  ;
  containersLegacyPath = "/var/lib/containers";
  containersStoragePath = "${cfg.storageRoot}/containers/storage";
  containersStorageCheck = pkgs.writeShellScript "nas-containers-storage-check" ''
    set -euo pipefail
    legacy=${lib.escapeShellArg containersLegacyPath}
    graphroot=${lib.escapeShellArg containersStoragePath}
    ${pkgs.util-linux}/bin/mountpoint -q -- ${lib.escapeShellArg cfg.storageRoot} || {
      echo "Refusing Podman storage operations before the NAS ZFS data root is mounted" >&2
      exit 1
    }

    if [[ -L "$legacy" || ! -d "$legacy" ]]; then
      exit 0
    fi
    if [[ -z "$(${pkgs.coreutils}/bin/ls -A "$legacy")" ]]; then
      exit 0
    fi

    echo "Legacy Podman storage is present at $legacy, but the configured graphroot is $graphroot." >&2
    echo "Starting Podman now would silently ignore the existing containers and images." >&2
    echo "Migrate the data while Podman is stopped, for example:" >&2
    echo "  install -d -m 0710 -o root -g root $graphroot" >&2
    echo "  cp -a --reflink=auto $legacy/. $graphroot/" >&2
    echo "  # Verify the copied data, then move the old directory aside safely." >&2
    echo "  mv $legacy $legacy.pre-nas-migration" >&2
    echo "Then reboot so the storage symlink is created." >&2
    exit 1
  '';
in
{
  config = {
    systemd.tmpfiles.rules = [
      "d ${cfg.storageRoot}/containers 0755 root root -"
      "d ${cfg.storageRoot}/containers/storage 0710 root root -"
      # L (without +): only create the symlink when absent, so existing Podman
      # storage under /var/lib/containers is never deleted or replaced.
      "L /var/lib/containers - - - - ${containersStoragePath}"
    ];

    # The symlink above cannot replace a pre-existing directory, so a legacy
    # graphroot would be ignored silently. Fail loudly instead, and keep
    # Podman from starting until the operator migrates.
    systemd.services.nas-containers-storage-check = {
      description = "Check for Podman storage left at the legacy graphroot";
      requires = [ "nas-storage-mount-guard.service" ];
      after = [ "nas-storage-mount-guard.service" ];
      before = [ "podman.service" "nas-managed-services-reconcile.service" ];
      # A locked appliance has nothing to check, and that is no failure.
      unitConfig.ConditionPathIsMountPoint = cfg.storageRoot;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = containersStorageCheck;
      };
    };
    systemd.services.podman = {
      unitConfig.AssertPathIsMountPoint = cfg.storageRoot;
      requires = [ "nas-containers-storage-check.service" ];
      after = [ "nas-containers-storage-check.service" ];
    };
    # Only images that lost their tag to a newer pull. A stopped application
    # keeps its image, because its registry can be unreachable.
    systemd.services.nas-podman-image-prune = {
      description = "Remove Podman images that a newer pull replaced";
      unitConfig.ConditionPathIsMountPoint = cfg.storageRoot;
      requires = [ "nas-containers-storage-check.service" ];
      after = [ "nas-containers-storage-check.service" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.podman}/bin/podman image prune --force";
      };
    };

    virtualisation.podman.enable = true;
    virtualisation.containers.storage.rootful.settings = {
      storage = {
        driver = "overlay";
        graphroot = containersStoragePath;
        runroot = "/run/containers/storage";
      };
    };
    virtualisation.libvirtd = lib.mkIf cfg.virtualization.enable {
      enable = true;
      onShutdown = "shutdown";
      shutdownTimeout = 180;
      parallelShutdown = 2;
      allowedBridges = cfg.virtualization.allowedBridges;
      qemu = {
        package = pkgs.qemu_kvm;
        runAsRoot = cfg.virtualization.runAsRoot;
        swtpm.enable = cfg.virtualization.swtpm;
        vhostUserPackages = lib.optional cfg.virtualization.virtiofs pkgs.virtiofsd;
      };
    };
  };
}
