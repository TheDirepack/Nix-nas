{ lib, pkgs, nasInternal, ... }:

# The mode in which only another network, such as a VPN, has SSH and the pages of
# the administrators. nas-lan-management switches it; reverse-proxy.nix refuses
# the pages.
let
  inherit (nasInternal) failureAlert lanManagementRuntime nasServiceCommands overlayNetworks;
  nasLanManagement = pkgs.writeShellApplication {
    name = "nas-lan-management";
    runtimeInputs = [ pkgs.iproute2 pkgs.nftables pkgs.systemd ];
    text = ''exec ${nasServiceCommands}/libexec/nas-lan-management "$@"'';
  };
in
{
  # Also without a firewall and without other networks: a new configuration that
  # drops them has to open the LAN again.
  config = {
    environment.systemPackages = [ nasLanManagement ];
    environment.etc."nas-control/lan-management.json".text = builtins.toJSON {
      interfaces = lib.mapAttrsToList (_: network: network.interface)
        (lib.filterAttrs (_: network: network.ssh) overlayNetworks);
    };
    systemd.tmpfiles.rules = [
      "d /var/lib/nas-lan-management 0700 root root -"
      # Caddy looks for a file here.
      "d ${lanManagementRuntime} 0755 root root -"
    ];

    # Without RemainAfterExit it runs again with each new configuration, which can
    # remove the other network.
    systemd.services.nas-lan-management = {
      description = "Open or close SSH and the administration pages on the LAN";
      wantedBy = [ "multi-user.target" ];
      before = [ "sshd.service" "caddy.service" ];
      after = [ "nftables.service" ];
      onFailure = failureAlert;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nasLanManagement}/bin/nas-lan-management apply";
        CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/nas-lan-management" lanManagementRuntime ];
        RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
        SystemCallArchitectures = "native";
      };
    };
    systemd.timers.nas-lan-management = {
      description = "End of a closure that no administrator has kept";
      timerConfig = {
        OnActiveSec = "10min";
        AccuracySec = "1s";
        RemainAfterElapse = false;
      };
    };
  };
}
