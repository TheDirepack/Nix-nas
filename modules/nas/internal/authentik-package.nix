{ lib, pkgs }:

pkgs.authentik.override {
  python3 = pkgs.python3 // {
    override = pythonArgs: pkgs.python3.override (pythonArgs // {
      packageOverrides = lib.composeExtensions pythonArgs.packageOverrides (final: previous: {
        authentik-django = previous.authentik-django.overridePythonAttrs (old: {
          dependencies = old.dependencies ++ [ final.django-csp ];
        });
      });
    });
  };
  fetchFromGitHub = sourceArgs:
    let source = pkgs.fetchFromGitHub sourceArgs;
    in if (sourceArgs.owner or "") == "goauthentik" && (sourceArgs.repo or "") == "authentik" then
      pkgs.applyPatches {
        name = "authentik-accessible-source";
        src = source;
        patches = [
          ../../../authentik/patches/authentik-accessibility.patch
          ../../../authentik/patches/authentik-known-device-cookie.patch
          ../../../authentik/patches/authentik-blueprint-apply-failure.patch
          ../../../authentik/patches/authentik-blueprint-transaction-lock.patch
          ../../../authentik/patches/authentik-csp.patch
        ];
      }
    else source;
}
