{ config, lib, pkgs, nasInstallationReadyTestFixture, ... }:

{
  imports = [
    ./options/core.nix
    ./options/hardware.nix
    ./options/storage.nix
    ./options/applications.nix
    ./options/power.nix
    ./options/virtualization.nix
    ./options/operations.nix
    ./options/management.nix
    ./config/validation.nix
    ./config/install-readiness.nix
    ./config/network-firewall.nix
    ./config/remote-access.nix
    ./config/lan-management.nix
    ./config/host-platform.nix
    ./config/virtualization.nix
    ./config/identities.nix
    ./config/application-services.nix
    ./config/first-start-worker.nix
    ./config/reverse-proxy.nix
    ./config/caddy-select.nix
    ./config/observability.nix
    ./config/alertmanager-ntfy.nix
    ./config/storage-monitoring.nix
    ./config/backup.nix
    ./config/cloud-sync.nix
    ./config/old-versions.nix
    ./config/systemd-services.nix
    ./config/schedules.nix
    ./config/system.nix
    ./config/managed-services.nix
    ./config/managed-services-transactions.nix
    ./config/managed-services-lifecycle.nix
    ./config/managed-services-generations.nix
    ./config/managed-services-network-platform.nix
    ./config/managed-services-authentik-blueprint.nix
    ./config/vaultwarden-identity.nix
    ./config/managed-services-seed-v2.nix
  ];

  _module.args.nasInternal = import ./internal { inherit config lib pkgs nasInstallationReadyTestFixture; };
  _module.args.nasInstallationReadyTestFixture = lib.mkDefault false;
}
