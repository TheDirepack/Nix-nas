---
name: nix-build-in-podman
description: How to check the Go package's Nix build locally although the host has no Nix
metadata:
  type: reference
---

The host has no usable Nix, but `podman run nixos/nix nix-build <expr>` works (about 5 min). Export the tree with `git archive`, mount it at /src, and import `modules/nas/internal/secret-tools.nix` with the nixpkgs revision from `flake.lock` and empty strings for its other arguments, then build `.nasKeepass`.

Verified 2026-12-10. Nix builds refuse setgid/setuid chmod (seccomp), so Go tests under `go/cmd/` that create such directories fail only there. CI reaches this build only after the Gobra shards, so checking it first saves a long cycle. See [[python-go-port-plan]].
