# Managed applications

Each application is one YAML file in `/var/lib/nas-control/services/`. Edit it in **NAS Overview**, or with `nas-managed-services-control`. Files that an application needs, such as its source, are in `/var/lib/nas-control/apps/<id>/`.

`runtime.type` selects how the application runs:

| Type | Use it for |
| --- | --- |
| `oci` | A container image |
| `python` | A Python program; the appliance builds its image |
| `quadlet` | An existing `.container` file |
| `compose` | An existing Compose file |
| `vm` | A virtual machine |
| `systemd` | A unit that the NixOS configuration already provides |

A command that is none of these belongs in the NixOS configuration as a unit.

## Add a Python application

1. Put the program in `/var/lib/nas-control/apps/<id>/src`.
2. Pin the dependencies there, if there are any. Use `uv lock` for a project with `pyproject.toml`, or a `requirements.txt` with hashes, for example from `uv pip compile --generate-hashes`.
3. Add the application:

   ```yaml
   services:
     reports:
       name: Reports
       workload: {kind: daemon}
       runtime:
         type: python
         entrypoint: {script: reports.py}
       routes:
         main:
           target: {type: http, port: 8070}
           exposure: {type: path, paths: [/reports]}
           auth: {mode: identity, capability: access}
   ```

The program must listen on all addresses of its container, `0.0.0.0`. The route publishes the port to the reverse proxy only.

The first build needs an internet connection. Later starts use the image layers that are already there and take a newer base image when the registry can be reached. A change in the source builds a new image and restarts the application.

- To stay on one Python version, set `runtime.image`, for example to `docker.io/library/python:3.14-slim`.
- To write to a storage resource, set `runtime.uid` to the user that owns it. The application never runs as `root`.
- If the application does not start, read the build first: `journalctl -u nas-v2-<id>-build.service`.
