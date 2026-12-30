{ lib, ... }:

{
  options.nas = {
    networking = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Use NetworkManager as the runtime network configuration authority exposed through Cockpit.";
      };
      applicationVlanParent = lib.mkOption {
        type = lib.types.nullOr (lib.types.strMatching "^[A-Za-z0-9_.:-]+$");
        default = null;
        description = ''
          Optional host trunk interface used when a Managed Services V2 application selects
          network.vlanId. Applications choose only the VLAN ID; the physical parent remains
          platform configuration so the same desired state stays portable across hosts.
        '';
      };
      firewall = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Use firewalld as the runtime firewall authority with its nftables backend.";
        };
        zone = lib.mkOption {
          type = lib.types.strMatching "^[A-Za-z0-9_.-]+$";
          default = "nas-lan";
          description = "Initial firewalld zone assigned to trusted NAS interfaces and NetworkManager connections.";
        };
      };
      overlays = lib.mkOption {
        type = lib.types.attrsOf (lib.types.submodule {
          options = {
            interface = lib.mkOption {
              type = lib.types.strMatching "^[A-Za-z0-9_.-]{1,15}$";
              example = "wt0";
              description = "Interface through which the clients of this network reach the NAS.";
            };
            management = lib.mkOption {
              type = lib.types.listOf (lib.types.enum [ "ssh" "console" ]);
              default = [ ];
              description = ''
                Parts of the management plane that are open on this network: `ssh` for
                port 22, and `console` for Cockpit and the monitoring pages.
              '';
            };
          };
        });
        default = { };
        example = { vpn = { interface = "wg0"; management = [ "console" ]; }; };
        description = ''
          Networks beside the LAN, such as a VPN whose interface something else on this
          system sets up. `nas.remoteAccess` adds the networks `tailscale` and `netbird`.
          A Managed Services V2 application is reachable there only on the routes and
          listeners that list the name of the network under `networks`.
        '';
      };
    };

    remoteAccess = lib.mapAttrs (name: client: {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Connect the NAS to ${client.title} while it is unlocked. Store the key of the
          NAS with `nas-secrets ${client.command}`. Nothing is open on the network until
          an application or `nas.networking.overlays.${name}.management` names it.
        '';
      };
      controlServer = lib.mkOption {
        type = lib.types.strMatching "https?://[A-Za-z0-9.-]+(:[0-9]+)?";
        default = client.server;
        example = "https://vpn.example.net";
        description = ''
          ${client.owner} The NAS registers there once. To move it to another
          server, follow the documentation. Use https outside your own network.
        '';
      };
    }) {
      tailscale = {
        title = "a Tailscale network";
        command = "set-tailscale-auth-key";
        server = "https://controlplane.tailscale.com";
        owner = "Address of the service of Tailscale, or of your own Headscale server.";
      };
      netbird = {
        title = "a NetBird network";
        command = "set-netbird-setup-key";
        server = "https://api.netbird.io:443";
        owner = "Address of the service of NetBird, or of your own NetBird server.";
      };
    };

    mcp.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Let agents manage the NAS over the Model Context Protocol, at
        `https://HOST/mcp/NAME` on the LAN and on each network whose `management` has
        `console`. An administrator adds each agent in Cockpit and sets what it may do;
        without that no agent can do anything. The server runs only while the NAS is
        unlocked.
      '';
    };

    observability = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Install single-node VictoriaMetrics, Telegraf, optional Grafana, vmalert, Alertmanager, and native ntfy notification components.";
      };
      retentionTime = lib.mkOption {
        type = lib.types.str;
        default = "30d";
        description = "VictoriaMetrics local time-series retention duration.";
      };
      serviceUid = lib.mkOption {
        type = lib.types.int;
        default = 955;
        description = "Fixed host UID used for writable observability application state.";
      };
      serviceGid = lib.mkOption {
        type = lib.types.int;
        default = 955;
        description = "Fixed host GID used for writable observability application state.";
      };
      victoriaMetricsPort = lib.mkOption {
        type = lib.types.port;
        default = 8428;
        description = "Loopback single-node VictoriaMetrics web/API port.";
      };
      vmalertPort = lib.mkOption {
        type = lib.types.port;
        default = 8880;
        description = "Loopback vmalert health and status port.";
      };
      alertmanagerPort = lib.mkOption {
        type = lib.types.port;
        default = 9093;
        description = "Loopback Alertmanager web/API port.";
      };
      alertNtfyBridgePort = lib.mkOption {
        type = lib.types.port;
        default = 9094;
        description = "Loopback alertmanager-ntfy webhook bridge port.";
      };
      diagnosticsWeb.enable = lib.mkEnableOption "the administrator pages and launcher entries for VictoriaMetrics and Alertmanager";
      grafana = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable Grafana for historical NAS dashboards.";
        };
      };
      ntfy = {
        enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = "Enable the native ntfy push-notification server and Alertmanager notification delivery.";
        };
        port = lib.mkOption {
          type = lib.types.port;
          default = 2586;
          description = "Loopback ntfy HTTP port.";
        };
        publicPort = lib.mkOption {
          type = lib.types.port;
          default = 2443;
          description = "HTTPS port of ntfy on the appliance hostname. ntfy cannot run below a path, so it has its own port, open to the LAN zone.";
        };
        upstreamBaseUrl = lib.mkOption {
          type = lib.types.str;
          default = "";
          example = "https://ntfy.sh";
          description = "Public ntfy server that wakes the iPhone app. It gets a hash of the topic address and the message ID, not the text. Empty contacts nobody; then the iPhone app shows messages late.";
        };
      };
      thresholds = {
        filesystemWarningPercent = lib.mkOption {
          type = lib.types.ints.between 1 99;
          default = 15;
          description = "Alert when a monitored filesystem has less than this percentage available.";
        };
        filesystemCriticalPercent = lib.mkOption {
          type = lib.types.ints.between 1 99;
          default = 8;
          description = "Critical alert threshold for available filesystem percentage.";
        };
        diskTemperatureCelsius = lib.mkOption {
          type = lib.types.ints.between 30 100;
          default = 55;
          description = "SMART temperature warning threshold in Celsius.";
        };
      };
    };

  };
}
