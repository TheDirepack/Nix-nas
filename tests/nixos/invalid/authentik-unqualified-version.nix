{ ... }:
{
  nixpkgs.overlays = [ (_: prev: { authentik = prev.authentik // { version = "2026.6.0"; }; }) ];
}
