{ config, lib, pkgs, nasInternal, ... }:

# The applications a new appliance starts with. Everything that belongs to the
# appliance itself (identity, storage, backups, monitoring, updates, Cockpit) is
# ordinary NixOS configuration and never appears in the desired state.
let
  cfg = config.nas;
  desiredPath = "/var/lib/nas-control/services";
  schemaPath = "/etc/nas-control/managed-services-v3.schema.json";
  platformPath = "/etc/nas-control/platform-capabilities.json";
  inherit (nasInternal) syncthingGuiPort syncthingSyncPort syncthingDiscoveryPort vaultwardenPort;

  daemon = unit: name: {
    inherit name;
    managed = true;
    workload = { kind = "daemon"; activation = "persistent"; };
    runtime = { type = "systemd"; inherit unit; };
  };
  pathRoute = paths: target: auth: {
    inherit target auth;
    exposure = { type = "path"; inherit paths; };
  };
  httpTarget = port: { type = "http"; host = "127.0.0.1"; inherit port; };
  copypartyTarget = { type = "unix-http"; socket = "/run/copyparty/http.sock"; };
  identity = capability: { mode = "identity"; inherit capability; };
  capability = id: title: { inherit id title; };
  portal = title: category: icon: order: {
    visible = true;
    inherit title category icon order;
  };
  portListener = protocol: port: {
    inherit protocol;
    exposure = { inherit port; };
    firewall = true;
  };

  services = {
    copyparty = (daemon "copyparty.service" "CopyParty file service") // {
      authorization.capabilities = [
        (capability "files" "Browse and manage files")
        (capability "webdav" "Use WebDAV")
        (capability "admin" "Administer CopyParty")
      ];
      listeners = lib.optionalAttrs cfg.tftp.enable {
        tftp-request = (portListener "udp" cfg.tftp.port) // {
          targetPort = cfg.tftp.internalPort;
        };
        tftp-response = {
          protocol = "udp";
          exposure = {
            start = cfg.tftp.responsePortStart;
            end = cfg.tftp.responsePortEnd;
          };
          firewall = true;
        };
      };
      routes = {
        admin = (pathRoute [ "/shares/admin" ] copypartyTarget (identity "admin")) // { portal.visible = false; };
        dav = (pathRoute [ "/shares/dav" ] copypartyTarget (identity "webdav")) // {
          proxy.stripPrefix = "/shares/dav";
          portal.visible = false;
        };
        # Without its prefix, a WebDAV path names a volume from the root.
        dav-admin = (pathRoute [ "/shares/dav/shares/admin" ] copypartyTarget (identity "admin")) // {
          proxy.stripPrefix = "/shares/dav";
          portal.visible = false;
        };
        files = (pathRoute [ "/shares" ] copypartyTarget (identity "files")) // {
          portal = portal "Files" "Files" "folder" 10;
        };
        share = (pathRoute [ "/share" ] copypartyTarget { mode = "upstream"; }) // { portal.visible = false; };
      };
    };
  }
  // lib.optionalAttrs cfg.syncthing.enable {
    syncthing = (daemon "syncthing.service" "Syncthing synchronization service") // {
      authorization.capabilities = [
        (capability "access" "Use personal Syncthing synchronization")
        (capability "admin" "Administer Syncthing")
      ];
      listeners = {
        sync-tcp = portListener "tcp" syncthingSyncPort;
        sync-quic = portListener "udp" syncthingSyncPort;
        local-discovery = portListener "udp" syncthingDiscoveryPort;
      };
      routes.web = (pathRoute [ "/syncthing" ] (httpTarget syncthingGuiPort) (identity "admin")) // {
        proxy = {
          stripPrefix = "/syncthing";
          requestHeaders.Host = "127.0.0.1:${toString syncthingGuiPort}";
        };
        portal = portal "Syncthing" "Files" "sync" 20;
      };
    };
  }
  // lib.optionalAttrs cfg.vaultwarden.enable {
    vaultwarden = (daemon "vaultwarden.service" "Vaultwarden password manager") // {
      authorization.capabilities = [
        (capability "access" "Use Vaultwarden")
        (capability "admin" "Access Vaultwarden administration")
      ];
      # Vaultwarden limits and logs sign-in attempts by this address.
      routes = lib.mapAttrs (_: route: route // {
        proxy.requestHeaders.X-Real-IP = "{http.request.remote.host}";
      }) {
        admin = (pathRoute [ "/vault/admin" ] (httpTarget vaultwardenPort) (identity "admin")) // { portal.visible = false; };
        # The Bitwarden apps and extensions cannot complete a browser sign-in in
        # front of the server. Vaultwarden authenticates these paths itself.
        clients = (pathRoute [ "/vault/api" "/vault/attachments" "/vault/identity" "/vault/icons" "/vault/notifications" ] (httpTarget vaultwardenPort) { mode = "upstream"; }) // { portal.visible = false; };
        web = (pathRoute [ "/vault" ] (httpTarget vaultwardenPort) (identity "access")) // {
          portal = portal "Vaultwarden" "Home" "lock" 30;
        };
      };
    };
  }
  // lib.optionalAttrs (cfg.power.ups.enable && cfg.power.ups.web.enable) {
    ups-web = (daemon "podman-nut-webgui.service" "NUT web interface") // {
      workload = { kind = "daemon"; activation = "on-demand"; idleSeconds = 600; };
      authorization.capabilities = [ (capability "admin" "Administer UPS monitoring") ];
      readiness.probes = [ { type = "tcp"; port = cfg.power.ups.web.port; } ];
      routes.web = (pathRoute [ "/ups/" ] (httpTarget cfg.power.ups.web.port) (identity "admin")) // {
        proxy.responseHeaders."X-Frame-Options" = "SAMEORIGIN";
        portal = portal "UPS" "Monitoring" "battery" 90;
      };
    };
  };

  seedFile = (pkgs.formats.yaml { }).generate "managed-services-seed-v2.yaml" {
    schemaVersion = 3;
    inherit services;
  };
in
{
  config.systemd.services.nas-managed-services-seed.postStart = lib.mkAfter ''
    ${nasInternal.nasV2}/bin/nas-v2 seed \
      --desired ${lib.escapeShellArg desiredPath} \
      --seed ${lib.escapeShellArg seedFile} \
      --group nas-operations \
      --schema ${lib.escapeShellArg schemaPath} \
      --platform ${lib.escapeShellArg platformPath}
  '';
}
