{ config, lib, ... }:

{
  options.nas = {
    memoryProfile = lib.mkOption {
      type = lib.types.enum [ "performance" "balanced" "low-memory" ];
      default = "balanced";
      description = ''
        Resource profile for tunable NAS services. "balanced" preserves the
        Alpha.4 low-resource defaults, "performance" allows larger caches and
        faster telemetry, and "low-memory" trades some throughput/cache hit
        rate for a smaller resident working set. This does not impose a hard
        global memory limit and does not include ZFS ARC.
      '';
    };
    hostPolicy = {
      mutableLocalPasswords = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow runtime mutation of local Linux/PAM passwords. This is a host-wide NixOS policy and is disabled by default in the reusable module.";
      };
      directCockpitRecovery = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Deprecated. Cockpit is only reachable through the Caddy reverse proxy (loopback-only listener); this option no longer exposes a direct Cockpit listener.";
      };
    };
    installationReady = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enables strict hardware, SSH, network, and ZFS readiness assertions before installation.";
    };
    configurationDir = lib.mkOption {
      type = lib.types.str;
      default = "/etc/nixos/nixos-nas";
      description = "Root-owned configuration tree used by nas-preflight and nas-update.";
    };
    firstStart = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Automatically publish first-start state at boot and expose the resumable setup workflow in Cockpit until setup is complete.";
      };
      configFile = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/nas-first-start/first-run.json";
        description = "Root-owned first-run JSON consumed by setup. The wizard can create a missing plan at the default state path; custom paths can supply a reviewed plan in advance.";
      };
    };
    trustedInterfaces = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "^[A-Za-z0-9_.:-]+$");
      default = [ ];
      description = "LAN interfaces allowed to reach SSH, HTTPS, mDNS, Syncthing, and optional TFTP. Empty is fail-closed.";
    };
    identity = {
      publicHost = lib.mkOption {
        type = lib.types.strMatching "^[A-Za-z0-9.-]+(:[0-9]+)?$";
        default = "${config.networking.hostName}.local";
        description = "The single browser-facing NAS hostname, optionally with the HTTPS port of an external forward to it. Caddy serves only this host, every built-in interface is a path under it (Cockpit at /cockpit, files at /shares), and Authentik, Cockpit and application redirect URLs use it. Additional hostnames exist only as explicit Managed Services V2 hostname routes.";
      };
      authentikPath = lib.mkOption {
        type = lib.types.strMatching "^/[A-Za-z0-9._/-]*/$";
        default = "/identity/";
        description = "Public subpath where Authentik is served. It must begin and end with a slash.";
      };
      samlFormActionOrigins = lib.mkOption {
        type = lib.types.listOf (
          lib.types.strMatching "^https://[A-Za-z0-9.-]+(:[0-9]+)?$"
        );
        default = [ ];
        example = [ "https://idp.example.org" ];
        description = "External SAML identity-provider origins allowed as CSP form-action targets for HTTP-POST bindings. Origins only: https scheme and host, no path.";
      };
      authentikOutpostPort = lib.mkOption {
        type = lib.types.port;
        default = 1022;
        description = "Loopback port used by the dedicated Authentik proxy outpost. It must be below 1024 so that only a privileged process can bind it; Caddy trusts every forward-auth answer from this port.";
      };
      bootstrapEmail = lib.mkOption {
        type = lib.types.strMatching "^[^[:space:]@]+@[^[:space:]@]+$";
        default = "admin@nas.local";
        description = "Email used only when Authentik initially creates akadmin. Changing it later does not rename the existing account.";
      };
      userGroup = lib.mkOption {
        type = lib.types.str;
        default = "nas_users";
        description = "Baseline Authentik human-user group. It grants no NAS application permissions; assign the canonical application.<service>.<capability> groups in Authentik instead.";
      };
      guestGroup = lib.mkOption {
        type = lib.types.str;
        default = "nas_guests";
        description = "Authentik group used for restricted guest identities.";
      };
      disabledGroup = lib.mkOption {
        type = lib.types.str;
        default = "nas_disabled";
        description = "Authentik group whose members are denied NAS application access; CopyParty applies its own native ACL policy.";
      };
      syncInterval = lib.mkOption {
        type = lib.types.str;
        default = "5min";
        description = "How often the reserved Authentik identity model is validated and Authentik-owned Syncthing device declarations are reconciled.";
      };
    };
    secrets = {
      keepassDatabase = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/nas-control-plane/nas-secrets/NAS.kdbx";
        description = "KeePassXC database containing machine secrets. The database password is entered interactively and is never persisted by this project.";
      };
      keepassKeyFile = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional KeePassXC database key-file path. The database password is still entered interactively.";
      };
      keepassGroup = lib.mkOption {
        type = lib.types.str;
        default = "NixOS NAS";
        description = "KeePassXC group containing appliance secret entries.";
      };
    };

    testing.installationReadyFixture = lib.mkOption {
      type = lib.types.bool;
      default = false;
      internal = true;
      visible = false;
      description = "CI-only switch proving installation-ready assertions with synthetic hardware.";
    };
    testing.readOnlyPackageSet = lib.mkOption {
      type = lib.types.bool;
      default = false;
      internal = true;
      visible = false;
      description = "CI-only switch for test frameworks that provide an immutable package set.";
    };

    desktop.enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable an optional local XFCE session for maintenance or graphical KeePassXC editing. Secret activation itself uses keepassxc-cli and does not require a desktop session.";
    };
  };
}
