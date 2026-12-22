{ lib, ... }:

{
  config.systemd.services = lib.mkMerge [
    {
      nas-managed-services-authentik-reconcile = {
        # First-boot identity uses Authentik's bootstrap token. Apply the V2
        # capability projection only after that one-time bootstrap has completed.
        # Applications that need base identity state declare `completed` on the
        # identity job in the desired state instead.
        requires = lib.mkOverride 90 [ "authentik.service" "nas-identity-bootstrap.service" ];
        after = lib.mkOverride 90 [
          "authentik.service"
          "nas-identity-bootstrap.service"
          "nas-managed-services-reconcile.service"
        ];
      };
    }
  ];
}
