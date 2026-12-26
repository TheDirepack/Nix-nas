{ config, lib, pkgs, nasInternal, ... }:

# Announces the names *.local of the applications in the LAN. Avahi itself
# announces only the name of the NAS.
let
  cfg = config.nas;
  announce = pkgs.writeShellApplication {
    name = "nas-announce-names";
    runtimeInputs = [ pkgs.avahi pkgs.coreutils pkgs.iproute2 pkgs.jq ];
    text = ''
      # Read the changes before the addresses, so that none is lost in between.
      exec 3< <(ip -4 monitor address)
      addresses() {
        ip -json -4 address show scope global | jq -r --args '
          .[] | select(.ifname | IN($ARGS.positional[])) | .addr_info[].local' ${lib.escapeShellArgs cfg.trustedInterfaces}
      }
      known="$(addresses)"
      while read -r name; do
        for address in $known; do
          # Without --no-reverse the address would belong to one name only.
          avahi-publish --address --no-reverse "$name" "$address" &
        done
      done < <(jq -r '
        [.services[] | select(.enabled != false) | .routes[]? | select((.networks // ["lan"]) | index("lan"))
          | .exposure.hostnames[]? | ascii_downcase | select(endswith(".local"))] | unique[]' "$CREDENTIALS_DIRECTORY/effective")
      # A renewed lease reports the same address again.
      while read -r _ <&3; do
        [[ "$(addresses)" == "$known" ]] || exit 0
      done
      exit 1
    '';
  };
in
{
  config = lib.mkIf (cfg.trustedInterfaces != [ ]) {
    # NixOS lets only the daemon itself announce something, and refuses the
    # requests of avahi-publish.
    services.avahi.settings.publish.disable-user-service-publishing = false;
    # Every apply that succeeds runs that unit. A change of the address of the NAS
    # ends this one, and its next start announces the new address.
    systemd.services.nas-caddy-select-applications.serviceConfig.ExecStartPost =
      "${pkgs.systemd}/bin/systemctl restart --no-block nas-application-names.service";
    systemd.services.nas-application-names = {
      description = "Announce the names of the applications in the LAN";
      requires = [ "avahi-daemon.service" ];
      after = [ "avahi-daemon.service" ];
      partOf = [ "nas-protected-services.target" ];
      unitConfig = {
        ConditionPathExists = [ "${nasInternal.secretRoot}/ready" "/run/nas-control/applied/effective.json" ];
        StartLimitIntervalSec = 0;
      };
      serviceConfig = {
        ExecStart = "${announce}/bin/nas-announce-names";
        LoadCredential = "effective:/run/nas-control/applied/effective.json";
        Restart = "always";
        RestartSec = 5;
        DynamicUser = true;
        CapabilityBoundingSet = "";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [ "@system-service" ];
      };
    };
  };
}
