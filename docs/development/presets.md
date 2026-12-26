# Application presets

A preset is a description of an application that works as it is. `nas-install-preset APP` copies it into the desired state, and from then on it is an ordinary application of the user. V2 and Cockpit know nothing about presets. If an application needs something that the V2 document cannot say, add that to V2 for every application.

## Files

`presets/<app>/` holds:

| File | Content |
|---|---|
| `service.yaml` | The V2 document with one service, whose ID is the name of the directory, and its storage |
| `compose.yaml` | The containers, for an application with more than one |
| `files/<resource>/` | The first files of a storage resource. They are copied only while it is empty. |
| `after.txt` | What the user must do next, if anything |

## Write one

1. Start from the official installation of the application, at a released version. Try the containers with `podman run --read-only --cap-drop all --security-opt no-new-privileges` first; that is close to what V2 does. Add `own-files` and `switch-user` to `sandbox.addCapabilities` only if the log says that they are missing.
2. Name each image with its registry, its version and its digest.
3. Put everything that must survive into storage below `/tank/apps/<app>`. Data that belongs to a backup gets `stateClass: authoritative`, a dataset `tank/nas/apps/<app>/<name>` and `consistency: zfs-snapshot`. Downloads and other files that come back by themselves get `stateClass: cache` and no dataset. Use no named volume, because such an application cannot be updated.
   An application that reads the shares gets a folder below `/tank/shares`, with `access: read`. A new folder there gets the owner and the mode of its parent.
4. Add a `readiness` check that fails when the database does not work. It also decides whether an update succeeded.
5. Choose the sign-in ([ADR-0008](adr-0008-application-sign-in.md)):
   - an application that only a browser uses: `auth: {mode: identity}` on a path;
   - an application with its own OpenID Connect, above all one with a phone app: the block `identity` and `mode: upstream`;
   - an application with neither: say in `after.txt` who can open it.
6. Use a path if the application supports one, otherwise the name `<app>.local`.
7. Write each value that the application needs and nobody must know as `@SECRET@` in `compose.yaml`.

`install.sh` replaces these defaults and nothing else, so do not invent placeholders:

| In the preset | On the NAS |
|---|---|
| `/tank/` | `nas.zfsRoot` |
| `tank/nas/` | `nas.zfsDataset` |
| `<app>.local` | The same on a NAS in `.local`, otherwise `<app>.<name of the NAS>`. An address `https://<app>.local/` also gets the port of `nas.identity.publicHost`. |
| `@SECRET@` | 64 random hexadecimal digits, the same at each place and after a second attempt |

## Tests

- `TestPresetsApplyTogether` in `go/cmd/nas-v2` finds every preset, compiles all of them together, and projects them with the real validators of Quadlet and systemd. It refuses an image without a digest and a preset without a readiness check.
- `tests/test_install_preset.py` covers `install.sh`.
- `tests/vm/presets.sh` installs the preset in the VM with its real images. Add a part that uses the application: a request through Caddy, the start of its sign-in, and one action that needs all of its containers. Remove the application at the end.
- Add the preset to the table in [Managed applications](../src/admin/applications.md#install-a-ready-preset).
