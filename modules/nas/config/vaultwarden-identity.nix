{ config, lib, nasInternal, ... }:

let
  cfg = config.nas;
  authentikEnvironment = nasInternal.authentikRuntimeEnvironmentFile;
  vaultwardenEnvironment = "${nasInternal.vaultwardenSecretDir}/environment";
in
{
  config.systemd.services.nas-vaultwarden-identity = lib.mkIf cfg.vaultwarden.enable {
    description = "Create the Authentik sign-in of Vaultwarden";
    onFailure = nasInternal.failureAlert;
    wantedBy = [ "nas-protected-services.target" ];
    partOf = [ "nas-protected-services.target" ];
    requires = [ "authentik.service" "nas-identity-bootstrap.service" ];
    after = [
      "authentik.service"
      "nas-identity-bootstrap.service"
      "nas-managed-services-authentik-reconcile.service"
    ];
    unitConfig.ConditionPathExists = [ authentikEnvironment vaultwardenEnvironment ];
    environment = {
      HOME = nasInternal.authentikDataDir;
      AUTHENTIK_BLUEPRINTS_DIR = "${nasInternal.authentikDataDir}/blueprints";
      NAS_AUTHENTIK_BLUEPRINT_PATH = "${../../../authentik/blueprints/nas-vaultwarden.yaml}";
      VAULTWARDEN_REDIRECT_URI = "${nasInternal.siteOrigin}/vault/identity/connect/oidc-signin";
    };
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      User = "authentik";
      Group = "authentik";
      # The client secret of Vaultwarden comes from the file of its own unit.
      EnvironmentFile = [
        authentikEnvironment
        "-${nasInternal.authentikUnlockedEnvironmentFile}"
        vaultwardenEnvironment
      ];
      ExecStart = nasInternal.nasApplyAuthentikBlueprint;
      Restart = "on-failure";
      RestartSec = "15s";
      UMask = "0077";
      NoNewPrivileges = true;
      PrivateTmp = true;
      PrivateDevices = true;
      ProtectHome = true;
      ProtectSystem = "strict";
      ProtectKernelTunables = true;
      ProtectKernelModules = true;
      ProtectKernelLogs = true;
      ProtectControlGroups = true;
      RestrictAddressFamilies = [ "AF_UNIX" ];
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      LockPersonality = true;
    };
  };
}
