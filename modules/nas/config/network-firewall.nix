{ config, lib, pkgs, nasInternal, nasInstallationReadyTestFixture, ... }:

let
  inherit (nasInternal)
    buddyDoor
    cfg
    overlayNetworks
  ;
  # Podman redirects published ports before firewalld looks at a zone, so the
  # zone marks its packets for the table nas-published of the applications. It must
  # match networkMark in go/internal/firewalld/published.go.
  networkMark = id: ''<rule priority="-1"><mark set="0x${lib.toLower (lib.toHexString id)}0000000/0x0fffffff"/></rule>'';
  # Everything else that is open here comes from the policies of the applications.
  overlayZones = lib.mapAttrsToList (name: network: {
    inherit (network) zone;
    xml = pkgs.writeText "nas-overlay-zone.xml" ''
      <zone target="default">
        <short>NixOS NAS network ${name}</short>
        <interface name="${network.interface}"/>
        ${networkMark network.id}
        ${lib.optionalString cfg.backup.enable ''<port port="${toString buddyDoor}" protocol="tcp"/>''}
      </zone>
    '';
  }) overlayNetworks;
  overlayZoneFiles = pkgs.linkFarm "nas-overlay-zones"
    (map (overlay: { name = "${overlay.zone}.xml"; path = overlay.xml; }) overlayZones);
  zone = cfg.networking.firewall.zone;
  firewallCmd = "${config.services.firewalld.package}/bin/firewall-cmd";
  nmcli = "${pkgs.networkmanager}/bin/nmcli";
  firewalldStateRoot = "/var/lib/nas-firewall/firewalld";
  firewalldSeedConfig = pkgs.writeText "nas-firewalld.conf" ''
    DefaultZone=drop
    CleanupOnExit=yes
    CleanupModulesOnExit=no
    FirewallBackend=nftables
    FlushAllOnReload=yes
    LogDenied=off
    NftablesTableOwner=yes
  '';
  # Without a connection the interface stays in the default zone, which drops
  # everything. That is no error: the port can be unplugged.
  trustInterface = pkgs.writeShellScript "nas-firewall-trust-interface" ''
    set -euo pipefail
    interface=$1
    connection="$(${nmcli} -g GENERAL.CONNECTION device show "$interface" 2>/dev/null | ${pkgs.coreutils}/bin/head -n1 || true)"
    if [[ -z "$connection" || "$connection" == "--" ]]; then
      echo "$interface has no NetworkManager connection; it is not opened." >&2
      exit 0
    fi
    if [[ "$(${nmcli} -g connection.zone connection show "$connection")" != ${lib.escapeShellArg zone} ]]; then
      ${nmcli} connection modify "$connection" connection.zone ${lib.escapeShellArg zone}
      ${nmcli} device reapply "$interface" >/dev/null
    fi
    ${firewallCmd} --zone=${lib.escapeShellArg zone} --change-interface="$interface"
  '';
  podmanHelpers = "${config.virtualisation.podman.package}/libexec/podman";
  # Netavark puts each container subnet into firewalld's trusted zone when it
  # finds firewalld on the bus. That zone wins over the zone of the bridge, so
  # no policy of an application would apply.
  netavarkWithoutFirewalld = pkgs.writeShellScriptBin "netavark" ''
    export DBUS_SYSTEM_BUS_ADDRESS=unix:path=/var/empty/no-bus
    exec ${podmanHelpers}/netavark "$@"
  '';
  trustedInterfacesArgs = lib.concatMapStringsSep " " lib.escapeShellArg cfg.trustedInterfaces;
  ownedServices = [ "ssh" "http" "https" "mdns" ];
  # The NAS-owned zone exposes SSH, mDNS, the Caddy front door (port 80 only
  # redirects), and the enabled NUT server and ntfy.
  # Cockpit is reachable only through Caddy at /cockpit on loopback and never
  # opens a LAN firewall port.
  ownedPorts = [
    { port = "443"; protocol = "udp"; }
  ] ++ map (owned: { port = toString owned.port; inherit (owned) protocol; }) nasInternal.optionalLanPorts;
  zoneXml = pkgs.writeText "nas-owned-zone.xml" ''
    <zone target="default">
      <short>NixOS NAS trusted management</short>
      <description>Exact NixOS NAS owned rule set. Local mutable additions belong in a separate zone.</description>
      ${lib.concatMapStringsSep "\n" (service: ''<service name="${service}"/>'') ownedServices}
      ${lib.concatMapStringsSep "\n" (entry: ''<port port="${entry.port}" protocol="${entry.protocol}"/>'') ownedPorts}
      ${networkMark 1}
    </zone>
  '';
  requiredRuleChecks = lib.concatStringsSep "\n" (
    (map (service: ''
      ${firewallCmd} --zone=${lib.escapeShellArg zone} --query-service=${lib.escapeShellArg service} >/dev/null || {
        echo "Required service ${service} is missing from ${zone}." >&2
        exit 1
      }
    '') ownedServices)
    ++ (map (entry: ''
      ${firewallCmd} --zone=${lib.escapeShellArg zone} --query-port=${lib.escapeShellArg "${entry.port}/${entry.protocol}"} >/dev/null || {
        echo "Required port ${entry.port}/${entry.protocol} is missing from ${zone}." >&2
        exit 1
      }
    '') ownedPorts)
  );
  # An owner can open a port in another zone on purpose, for example for a VPN.
  # That must not close the web interface.
  otherZoneWarnings = lib.concatStringsSep "\n" (
    (map (service: ''
      if ${firewallCmd} --zone="$other_zone" --query-service=${lib.escapeShellArg service} >/dev/null 2>&1; then
        echo "Warning: NAS-owned service ${service} is also open in zone $other_zone." >&2
      fi
    '') ownedServices)
    ++ (map (entry: ''
      if ${firewallCmd} --zone="$other_zone" --query-port=${lib.escapeShellArg "${entry.port}/${entry.protocol}"} >/dev/null 2>&1; then
        echo "Warning: NAS-owned port ${entry.port}/${entry.protocol} is also open in zone $other_zone." >&2
      fi
    '') ownedPorts)
  );
in
{
  config = lib.mkIf cfg.networking.enable {
    networking.networkmanager = {
      enable = true;
      dns = "systemd-resolved";
      # A connection of NetworkManager would move the interface to another zone.
      unmanaged = lib.mapAttrsToList (_: network: "interface-name:${network.interface}") overlayNetworks;
    };
    services.resolved.enable = true;

    services.firewalld = lib.mkIf cfg.networking.firewall.enable {
      enable = true;
      extraArgs = [ "--system-config=${firewalldStateRoot}" ];
      settings = {
        DefaultZone = "drop";
        FirewallBackend = "nftables";
        NftablesTableOwner = true;
        CleanupOnExit = true;
        FlushAllOnReload = true;
        LogDenied = "off";
      };
    };
    networking.firewall = lib.mkIf cfg.networking.firewall.enable {
      enable = true;
      backend = "firewalld";
      allowedTCPPorts = [ ];
      allowedUDPPorts = [ ];
      interfaces = { };
    };

    virtualisation.containers.containersConf.settings.engine.helper_binaries_dir =
      lib.mkIf cfg.networking.firewall.enable [ "${netavarkWithoutFirewalld}/bin" podmanHelpers ];

    # Image builds and containers started by hand. Their zone and policies come
    # from the V2 projection. The name server of the NAS is usually the router,
    # which they cannot reach, so they need Podman's resolver.
    virtualisation.podman.defaultNetwork.settings = {
      dns_enabled = true;
      options.isolate = "strict";
    };

    systemd.services.firewalld = lib.mkIf cfg.networking.firewall.enable {
      restartTriggers = [ firewalldSeedConfig zoneXml ] ++ map (overlay: overlay.xml) overlayZones;
      serviceConfig = {
        # Firewalld claims this bus name after initializing its firewall state.
        Type = "dbus";
        BusName = "org.fedoraproject.FirewallD1";
        StateDirectory = "nas-firewall";
        StateDirectoryMode = "0700";
      };
      preStart = ''
        ${pkgs.coreutils}/bin/install -d -m 0700 ${firewalldStateRoot} ${firewalldStateRoot}/zones
        ${pkgs.coreutils}/bin/install -m 0600 ${firewalldSeedConfig} ${firewalldStateRoot}/firewalld.conf
        ${pkgs.coreutils}/bin/install -m 0600 ${zoneXml} ${firewalldStateRoot}/zones/${zone}.xml
        ${pkgs.runtimeShell} ${./drop-stale-network-policies.sh} ${firewalldStateRoot} ${overlayZoneFiles}
        ${pkgs.findutils}/bin/find ${firewalldStateRoot}/zones -maxdepth 1 -type f \
          \( -name '${zone}.xml.old' -o -name 'nas-net*.xml*' \) -delete
        ${lib.concatMapStrings (overlay: ''
          ${pkgs.coreutils}/bin/install -m 0600 ${overlay.xml} ${firewalldStateRoot}/zones/${overlay.zone}.xml
        '') overlayZones}
      '';
    };

    systemd.services.nas-firewall-baseline = lib.mkIf (
      cfg.networking.firewall.enable
      && cfg.trustedInterfaces != [ ]
    ) {
      description = "Reconcile the exact NetworkManager and firewalld NAS baseline";
      wantedBy = [ "multi-user.target" ];
      wants = [ "network-online.target" ];
      requires = [ "NetworkManager.service" "firewalld.service" ];
      after = [ "NetworkManager.service" "firewalld.service" "network-online.target" ];
      restartTriggers = [ zoneXml ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        StateDirectory = "nas-firewall";
        UMask = "0077";
      };
      path = [ pkgs.coreutils pkgs.gnugrep pkgs.networkmanager config.services.firewalld.package ];
      script = ''
        set -euo pipefail

        # The complete zone file is installed before firewalld starts. Never add
        # NAS rules to an interface's previous/default zone as a shortcut.
        ${firewallCmd} --check-config
        ${firewallCmd} --reload

        for interface in ${trustedInterfacesArgs}; do
          ${trustInterface} "$interface"
        done
      '';
    };

    # A port that gets its cable after the baseline ran.
    networking.networkmanager.dispatcherScripts = lib.mkIf (
      cfg.networking.firewall.enable
      && cfg.trustedInterfaces != [ ]
    ) [
      {
        type = "basic";
        source = pkgs.writeShellScript "nas-firewall-late-interface" ''
          [[ "$2" == up ]] || exit 0
          for interface in ${trustedInterfacesArgs}; do
            [[ "$1" != "$interface" ]] || exec ${trustInterface} "$interface"
          done
        '';
      }
    ];

    systemd.services.nas-management-network-guard = lib.mkIf (
      cfg.networking.firewall.enable
      && cfg.trustedInterfaces != [ ]
      && !nasInstallationReadyTestFixture
    ) {
      description = "Verify exact trusted-interface firewall policy before management access";
      wants = [ "network-online.target" ];
      requires = [ "firewalld.service" "nas-firewall-baseline.service" ];
      after = [ "firewalld.service" "nas-firewall-baseline.service" "NetworkManager.service" "network-online.target" ];
      # After a power cut the switch or the DHCP server can be slower than this
      # host. Retry, and start Caddy once the network is ready.
      unitConfig.StartLimitIntervalSec = 0;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        Restart = "on-failure";
        RestartSec = "15s";
        ExecStartPost = "${config.systemd.package}/bin/systemctl start --no-block caddy.service";
      };
      path = [ pkgs.coreutils pkgs.gnugrep pkgs.iproute2 pkgs.networkmanager config.services.firewalld.package ];
      script = ''
        set -euo pipefail
        usable=0
        for interface in ${trustedInterfacesArgs}; do
          # An unplugged second port must not close the NAS on the first one.
          ip -o address show dev "$interface" scope global 2>/dev/null | grep . >/dev/null || {
            echo "Trusted interface $interface has no global address; it is not in use." >&2
            continue
          }
          connection="$(${nmcli} -g GENERAL.CONNECTION device show "$interface")"
          [[ -n "$connection" && "$connection" != "--" ]] || {
            echo "Trusted interface $interface has no active NetworkManager profile." >&2
            exit 1
          }
          configured_zone="$(${nmcli} -g connection.zone connection show "$connection")"
          [[ "$configured_zone" == ${lib.escapeShellArg zone} ]] || {
            echo "NetworkManager profile $connection persists zone $configured_zone instead of ${zone}." >&2
            exit 1
          }
          current_zone="$(${firewallCmd} --get-zone-of-interface="$interface")"
          [[ "$current_zone" == ${lib.escapeShellArg zone} ]] || {
            echo "Trusted interface $interface is assigned to $current_zone instead of ${zone}." >&2
            exit 1
          }
          usable=$((usable + 1))
        done
        (( usable > 0 )) || { echo "No trusted interface has an address yet." >&2; exit 1; }

        ${requiredRuleChecks}
        while IFS= read -r other_zone; do
          [[ -n "$other_zone" && "$other_zone" != ${lib.escapeShellArg zone} ]] || continue
          ${otherZoneWarnings}
        done < <(${firewallCmd} --get-active-zones | ${pkgs.gawk}/bin/awk '/^[^[:space:]]/ { print $1 }')
      '';
    };
  };
}
