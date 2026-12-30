{ config, lib, pkgs, nasInternal, ... }:

# The clients of two VPNs. The control server decides which devices reach the
# NAS, and the firewall of the NAS decides what they find there: each client has
# an interface in a zone of the NAS (network-firewall.nix) and opens nothing.
let
  inherit (nasInternal) cfg secretRoot;
  inherit (cfg.remoteAccess) netbird tailscale;
  keys = "${secretRoot}/remote-access";
  # On the pool, because whoever has the state of a client is the NAS for the
  # other devices.
  stateRoot = "${cfg.storageRoot}/remote-access";
  target = [ "nas-protected-services.target" ];

  tunnel = state: {
    wantedBy = lib.mkForce target;
    partOf = target;
    requires = [ "nas-storage-mount-guard.service" ];
    after = [ "nas-storage-mount-guard.service" "firewalld.service" ];
    unitConfig.AssertPathExists = "${secretRoot}/ready";
    serviceConfig = {
      InaccessiblePaths = [ "/run/nas-secret-runtime" ];
      LockPersonality = true;
      NoNewPrivileges = true;
      ProtectControlGroups = true;
      ProtectHome = lib.mkForce true;
      ProtectKernelModules = true;
      ProtectSystem = "strict";
      ReadWritePaths = [ state ];
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      SystemCallArchitectures = "native";
    };
  };
  # After a power cut the internet can come back later than the NAS. The unit counts
  # as started and repeats the attempts itself: a unit that systemd restarts makes a
  # switch of the system fail, and pulls in the check of the pool while the NAS is
  # locked.
  enrolment = {
    script = lib.mkBefore ''
      if [[ -z "''${NAS_ENROLMENT_ATTEMPT-}" ]]; then
        export NAS_ENROLMENT_ATTEMPT=1
        until timeout 90 "$0"; do
          echo "Not connected yet, the next attempt follows in 30 seconds"
          sleep 30
        done
        exit 0
      fi
    '';
    serviceConfig.Type = lib.mkForce "exec";
  };

  tailscaleState = "${stateRoot}/tailscale";
  tailscaleSettings = [
    # Tailscale would accept everything from its interface otherwise.
    "--netfilter-mode=off"
    # Its own SSH server would not ask the firewall of the NAS.
    "--ssh=false"
    "--accept-dns=false"
    "--accept-routes=false"
  ];

  netbirdState = "${stateRoot}/netbird";
  netbirdServer = builtins.match "(https?)://(.*)" netbird.controlServer;
in
{
  config = lib.mkMerge [
    {
      assertions = [{
        assertion = !(tailscale.enable && netbird.enable);
        message = "Enable at most one built-in NAS VPN client: nas.remoteAccess.tailscale.enable or nas.remoteAccess.netbird.enable.";
      }];
    }

    (lib.mkIf (tailscale.enable || netbird.enable) {
      boot.kernelModules = [ "tun" ];
      systemd.tmpfiles.rules = [ "d ${stateRoot} 0711 root root -" ];
    })

    (lib.mkIf tailscale.enable {
      nas.networking.overlays.tailscale.interface = config.services.tailscale.interfaceName;

      systemd.tmpfiles.rules = [ "d ${tailscaleState} 0700 root root -" ];
      services.tailscale = {
        enable = true;
        # The command line gets the path of the key and not the key.
        authKeyFile = pkgs.writeText "nas-tailscale-key-reference" "file:${keys}/tailscale-auth-key";
        disableTaildrop = true;
        disableUpstreamLogging = true;
        extraDaemonFlags = [ "--state=${tailscaleState}/tailscaled.state" ];
        extraUpFlags = [ "--reset" "--login-server=${tailscale.controlServer}" ] ++ tailscaleSettings;
        extraSetFlags = [ "--accept-risk=lose-ssh" "--webclient=false" ] ++ tailscaleSettings;
      };
      systemd.services.tailscaled = lib.mkMerge [
        (tunnel tailscaleState)
        {
          # The NAS asks no router to open a port.
          environment.TS_DISABLE_PORTMAPPER = "true";
          serviceConfig.CapabilityBoundingSet = [ "CAP_NET_ADMIN" "CAP_NET_RAW" ];
        }
      ];
      # Neither an attempt nor a waiting start may outlive the unlocked state.
      systemd.services.tailscaled-autoconnect = lib.mkMerge [
        enrolment
        {
          partOf = [ "tailscaled.service" ];
          # The script of the module reports when it is connected, and fails if
          # nobody listens.
          serviceConfig.NotifyAccess = "all";
        }
      ];
      systemd.services.tailscaled-set = {
        partOf = [ "tailscaled.service" ];
        serviceConfig.SuccessExitStatus = "SIGTERM";
      };
    })

    (lib.mkIf netbird.enable {
      nas.networking.overlays.netbird.interface = config.services.netbird.clients.netbird.interface;

      systemd.tmpfiles.rules = [ "d ${netbirdState} 0700 netbird netbird -" ];
      services.netbird.clients.netbird = {
        port = 51820;
        interface = "wt0";
        dir.state = netbirdState;
        # Not root, so firewalld refuses to move the interface into its zone
        # "trusted", which NetBird asks for.
        hardened = true;
        ui.enable = false;
        openFirewall = false;
        openInternalFirewall = false;
        login = {
          enable = true;
          setupKeyFile = "${keys}/netbird-setup-key";
        };
        environment = {
          # With a filter of the kernel NetBird puts an accept rule into the tables
          # of the NAS that decide about published ports. Its own filter applies
          # the policies of the control server before a packet gets here.
          NB_WG_KERNEL_DISABLED = "true";
          NB_FORCE_USERSPACE_FIREWALL = "true";
          NB_DISABLE_NAT_MAPPER = "true";
        };
        config = {
          ManagementURL = {
            Scheme = builtins.elemAt netbirdServer 0;
            Host = builtins.elemAt netbirdServer 1;
          };
          DisableDNS = true;
          DisableClientRoutes = true;
          # NetBird forwards routed traffic with connections of its own, which
          # would look like connections of the NAS itself.
          DisableServerRoutes = true;
          RemoteJobsAllowed = false;
          ServerSSHAllowed = false;
        };
      };
      # The module lets it read the whole journal, for a report to its developers.
      users.users.netbird.extraGroups = lib.mkForce [ ];
      systemd.services.netbird = tunnel netbirdState;
      systemd.services.netbird-login = lib.mkMerge [
        enrolment
        # Without a stored key a NAS that is registered still connects.
        { serviceConfig.SetCredential = "setup-key:missing"; }
      ];
    })
  ];
}
