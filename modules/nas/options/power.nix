{ lib, ... }:

{
  options.nas = {
    power = {
      cpuGovernor = lib.mkOption {
        type = lib.types.nullOr (lib.types.enum [ "performance" "powersave" "ondemand" "conservative" "schedutil" ]);
        default = null;
        description = "Optional CPU frequency governor. Null leaves platform defaults unchanged.";
      };
      saving = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Let idle PCI Express and SATA links save power. A few devices become unstable with this.";
      };
      wakeOnLan = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Let a magic packet turn the NAS on. The firmware must allow it too.";
      };
      spinDown = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Stop each SATA hard disk that nobody used for a while. The next access waits until it runs again, about ten seconds.";
        };
        afterMinutes = lib.mkOption {
          type = lib.types.ints.between 1 1440;
          default = 45;
          description = "Minutes without a read or a write after which a disk stops. Frequent starts wear a disk out.";
        };
      };
      night = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Turn the NAS off each night and on again in the morning. It is locked in the morning, until someone enters the KeePassXC password.";
        };
        off = lib.mkOption {
          type = lib.types.strMatching "([01][0-9]|2[0-3]):[0-5][0-9]";
          default = "01:00";
          description = "Local time to turn off. Running work ends first; if it takes until shortly before nas.power.night.on, the NAS stays on.";
        };
        on = lib.mkOption {
          type = lib.types.strMatching "([01][0-9]|2[0-3]):[0-5][0-9]";
          default = "07:00";
          description = "Local time to turn on again. The clock of the mainboard does it.";
        };
      };
      ups = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable Network UPS Tools for local or network UPS monitoring and graceful shutdown.";
        };
        mode = lib.mkOption {
          type = lib.types.enum [ "standalone" "netserver" "netclient" ];
          default = "standalone";
          description = "NUT operation mode.";
        };
        name = lib.mkOption {
          type = lib.types.strMatching "^[A-Za-z0-9_.-]+$";
          default = "nas-ups";
          description = "NUT UPS identifier.";
        };
        description = lib.mkOption {
          type = lib.types.str;
          default = "NAS UPS";
          description = "Human-readable UPS description.";
        };
        driver = lib.mkOption {
          type = lib.types.str;
          default = "usbhid-ups";
          description = "NUT driver used in standalone or netserver mode.";
        };
        port = lib.mkOption {
          type = lib.types.str;
          default = "auto";
          description = "NUT driver port, commonly auto for USB HID UPS units.";
        };
        directives = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ ];
          description = "Additional ups.conf directives for the local UPS driver.";
        };
        monitorSystem = lib.mkOption {
          type = lib.types.str;
          default = "";
          description = "Explicit upsmon system identifier for netclient mode, such as ups@server:3493.";
        };
        monitorUser = lib.mkOption {
          type = lib.types.strMatching "^[A-Za-z0-9_.-]+$";
          default = "nasmon";
          description = "NUT monitoring username.";
        };
        passwordFile = lib.mkOption {
          type = lib.types.str;
          default = "/etc/nixos/secrets/nut-monitor-password";
          description = "Boot-available root-owned file containing the NUT monitor password.";
        };
        serverListenAddresses = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          default = [ "127.0.0.1" "::1" ];
          description = "Addresses on which upsd listens in standalone or netserver mode.";
        };
        web = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = true;
            description = "Expose the upstream NUT Web GUI through the NAS portal when NUT is enabled.";
          };
          image = lib.mkOption {
            type = lib.types.str;
            default = "ghcr.io/superioone/nut_webgui:0.11.0@sha256:b5ba23f05c47c79091c7390fa6c62bb55f57a5e0967fab88724dd8c1510bebb3";
            description = "NUT Web GUI OCI image, pinned by digest. Update deliberately after testing.";
          };
          port = lib.mkOption {
            type = lib.types.port;
            default = 9005;
            description = "Loopback NUT Web GUI HTTP port, separate from Authentik.";
          };
          upsdAddress = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1";
            description = "NUT data server address used by NUT Web GUI. Set this explicitly for netclient mode.";
          };
          upsdPort = lib.mkOption {
            type = lib.types.port;
            default = 3493;
            description = "NUT data server port used by NUT Web GUI.";
          };
          allowControl = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Allow NUT Web GUI SET and instant-command actions. False provides monitoring-only credentials.";
          };
        };
      };
    };
  };
}
