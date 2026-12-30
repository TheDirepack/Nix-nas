# Application presets

A preset is a description of an application that works as it is. `nas-preset install` copies it into the desired state, and from then on it is an ordinary application of the user. V2 knows nothing about presets. If an application needs something that the V2 document cannot say, add that to V2 for every application.

The presets live in [Nix-nas-presets](https://github.com/TheDirepack/Nix-nas-presets). Its README describes the format and how to write one. This repository has only `tests/fixtures/presets/example.yaml`, which uses every part of the format.

## Installation

`go/internal/preset` treats a preset as untrusted input:

1. `Catalogue` downloads `index.json`, and one preset, which must have the SHA-256 of the list. It follows only `https` and stops at 1 MiB. A link or a file has no checksum to compare with; the review below is what protects the user.
2. `Parse` refuses fields, files and formats that it does not know.
3. `prepare` changes nothing. It compiles the application with `nas-v2`, reads its Compose file with the control-plane reader, and admits one application with the preset's name whose storage stays under `<root>/apps/<id>/` or `<root>/shares/`. The control-plane review lists the access the administrator must approve.
4. `Install` works only with the digest of the text that was reviewed. It creates datasets and folders through `os.Root`, so a link in the shares leads nowhere else, then writes the sources and hands the application to `nas-managed-services-control`.

5. `setup` in the preset creates the first administrator of the application. `Install` writes a random password to `administrator.json` beside the sources, waits until the application runs, and sends the requests of the preset to the loopback address of its route, never to another host. They must all succeed. If one fails, somebody else may have claimed the application, so it is turned off. The last request should sign in with the new account. An application whose datasets still have files, and whose administrator was ready, keeps that account.

The Cockpit actions `presets`, `preset-review` and `preset-install` call the same command. They admit the name of a preset, an `https` link or a text, never a path on the NAS.

`preset.json` beside the sources of an application remembers where it came from, for `nas-preset diff`.

## A new version of the format

`format` changes only when an older NAS would misread a file. Then `index.json` also gets the new number, and an older NAS asks for an update. Keep the old files available for it at another address.

## Tests

- `TestPresetsApplyTogether` in `go/cmd/nas-v2` compiles all presets of a directory together, projects them with the real validators of Quadlet and systemd, and asks the installer about each one. It refuses an image without a digest and a preset without a readiness check. Here it reads the example; the checks of Nix-nas-presets run it on their directory, with `NAS_V2_TEST_PRESETS`.
- `tests/test_preset.py` and `go/internal/preset` cover the installer.
- `tests/vm/presets.sh` installs presets in the VM from the catalog with their real images. `nas.presets.catalogue` in `tests/nixos/vm-common.nix` pins the commit, so a change there cannot break this repository. Add an application here only if it uses a part of V2 that no other one does.
