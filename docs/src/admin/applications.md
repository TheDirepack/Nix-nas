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

Only files with the name `<id>.yaml` are read; others are ignored with a warning. When an edit cannot be applied, the last working version comes back and your edit is kept beside it as `<id>.yaml.rejected`; further ones get a number.

A command that is none of these belongs in the NixOS configuration as a unit.

## Install a ready preset

Some applications come with a tested description, so that you need not write one. In Cockpit, open **Managed services** and choose **Add from a preset**. Or run this on the NAS:

```bash
sudo nas-preset list
sudo nas-preset install immich
```

The list is [Nix-nas-presets](https://github.com/TheDirepack/Nix-nas-presets), a public repository that grows without an update of the NAS. The NAS downloads the list and the one preset that you choose, and only when you ask.

You can also import a preset from somewhere else: a link that starts with `https://`, or a file.

```bash
sudo nas-preset review https://github.com/someone/presets/blob/main/notes.yaml
sudo nas-preset install ./notes.yaml
```

Before anything changes, the NAS shows what the preset requests: its address, the access it gets, the folders it uses, and the images it downloads. It accepts storage only in the application's own folder and in the shares, and installs the exact text you reviewed. Third-party presets are unreviewed, so read this list as you would for any program you install.

The installation creates storage under `nas.storageRoot`, for example `/tank/apps/immich`, generates a database password, and adds the application. The first start downloads the images, about 3.5 GB for Immich. Read the text at the end: it lists any steps that require manual action.

The copy is yours. Change it like every other application; a newer preset never touches it. `sudo nas-preset diff immich` shows how the present preset differs from your copy, and you take over what you want in the editor.

If the installation fails, correct the cause and try again. To remove the application, use Cockpit. Its storage and `/var/lib/nas-control/apps/<id>/` stay until you delete them.

Some applications ask the first visitor to create the administrator. For these, a preset lets the NAS do that during the installation, with a random password. You see it at the end, and later with:

```bash
sudo nas-preset administrator jellyfin
```

If someone else in your network was faster, the installation fails and turns the application off. The NAS does not notice when you change the password in the application. If the text at the end asks you to create the first account yourself, do it at once: until then, anyone in your network can.

These applications need a name of their own. A NAS with a name in `.local` announces it in the network, for example `https://immich.local/`. With another name, such as `nas.example.org`, the address is for example `https://immich.nas.example.org/`, and your DNS server must know it.

`nas.presets.catalogue` names another list, for example a copy of your own. With `null`, presets come only from links and files.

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

The program must listen on all addresses of its container, `0.0.0.0`. `target.port` is the port inside the container, so several applications can use the same one. Only the reverse proxy can reach it.

The first build needs an internet connection. It reaches public addresses only, so a package server in your home network does not work. Later starts use the image layers that are already there and take a newer base image when the registry can be reached. A change in the source builds a new image and restarts the application.

- To stay on one Python version, set `runtime.image`, for example to `docker.io/library/python:3.14-slim`.
- To write to a storage resource, set `runtime.uid` to the user that owns it. The application never runs as `root`.
- If the application does not start, read the build first: `journalctl -u nas-v2-<id>-build.service`.

## Use an existing Compose file

Put the file in `/var/lib/nas-control/apps/<id>/compose.yaml` and set `runtime: {type: compose, source: /var/lib/nas-control/apps/<id>/compose.yaml}`. V2 starts one container for each Compose service. The containers share a network and find each other by their service name.

The file describes the containers only. Move the rest to the V2 document:

| In the Compose file | In the V2 document |
| --- | --- |
| `ports` | `routes` or `listeners`, with `runtimeTarget: <service>` |
| a host path in `volumes` | `storage`, with `target: <service>` |
| `env_file`, `secrets` | `credentials`, with `target: <service>` |
| `devices`, `gpus` | `resources.accelerators`, with `target: <service>` |
| `mem_limit`, `cpus`, `pids_limit` | `resources`, for each container |
| `networks`, `network_mode` | `network` |

Write the values into the file: `${NAME}` is refused. `credentials` can only name files that the NAS itself provides under `/run/nas-secrets`; an application cannot get a secret of its own from KeePassXC yet. Write such a secret into the Compose file, and make that file readable by `root` only. It is then stored on the encrypted data pool and in the backup. Named volumes stay in the file, and must be listed under `volumes`. An unsupported field is named in the error from `nas-managed-services-control`.

## Let an application use the accounts of the NAS

There are two ways:

- **The NAS checks the sign-in in front of the application.** Set `auth: {mode: identity, capability: access}` on the route. This works for every application with a web page. The application can read the user name from the request header `X-Authentik-Username`.
- **The application signs its users in itself**, if it supports OpenID Connect. Use this for an application with a mobile app, because an app cannot pass the check in front of the page. Set `mode: upstream` on the route and add a block `identity`:

  ```yaml
  identity:
    sso: oidc
    callbackPaths: [/notes/oauth/callback]
    environment:
      issuer: OIDC_ISSUER
      clientId: OIDC_CLIENT_ID
      clientSecret: OIDC_CLIENT_SECRET
  ```

`callbackPaths` are the addresses to which Authentik sends the user back, and `environment` names the variables in which the application expects the three values. Both are in the documentation of the application. The NAS creates the entry in Authentik and the client secret, and passes the values on. Only members of `application.<id>.access` and `nas_admin` can sign in.

A Compose application also needs `target`, the name of the service that gets the variables. A virtual machine and a session cannot use the block, and an application in a VLAN cannot use `sso: oidc`.

A container needs no network setting for this, also with `outboundDefault: deny`. The name of the NAS then leads to Authentik only: the application cannot open other pages of the NAS under it. In a container, the certificate of the NAS is trusted through the variables `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` and `NODE_EXTRA_CA_CERTS`. If the log of the application complains about the certificate, it reads none of them. Give it the file `/etc/nas-ca-bundle.crt` in the way that its documentation describes.

The NAS creates the entry in Authentik before it starts the application. If Authentik does not answer, the application starts without it, and the entry follows later.

### Let Authentik create the accounts

An application that supports SCIM can get its accounts from Authentik before anyone signs in, and lose them again. Add `provisioning: scim` to the block `identity`, alone or together with `sso: oidc`:

```yaml
identity:
  provisioning: scim
  scimRoute: web
  scimPath: /scim/v2
  environment:
    scimToken: SCIM_TOKEN
```

`scimRoute` is the ID of an application route, and `scimPath` is the path under which the application serves SCIM at that route's target. The route needs no other setting for this: it may be a route without a public address, and it may require NAS sign-in. `scimToken` names the variable that receives the token. The application must accept SCIM requests only with `Authorization: Bearer <token>`. The NAS derives the token from `application-sign-in-key` for this application alone, passes it on only in a file under `/run`, and gives it to Authentik without a file.

Authentik lists `/Users` and `/Groups` before each full synchronization, although it sends no group. An application that answers `/Groups` with an error gets no accounts from synchronization; returning an empty list is enough.

Authentik reaches the application through Caddy on `127.0.0.1:1017`. Only Authentik, `root` and Caddy can open that port, and the LAN cannot reach it. Caddy sends `/<id>/...` to `scimPath` at the target of the route, and answers everything else with 404.

Authentik creates an account for each member of `application.<id>.access` and `nas_admin`. It sends the user name, the display name, the address and whether the account is active, and no group. Authentik compares the accounts every four hours, and when you start the sync in Authentik under **Applications > Providers**. Then it removes the account of a person who left both groups with `DELETE /Users/<id>`. When an administrator disables an account in Authentik, the change reaches the application at once as `active: false`. Make the application keep the account of a deleted user disabled, so that a person who comes back finds their data.

The accounts follow the application entry `sso-<id>` in Authentik, and its bindings: the access group and `nas_admin`. Do not edit the entry. A virtual machine and a session cannot use the block.

### Let an application sign users in with LDAP

An application that supports LDAP authentication without OpenID Connect can bind through Authentik's LDAP outpost:

```yaml
identity:
  sso: ldap
  environment:
    ldapUrl: LDAP_URL
    ldapBaseDn: LDAP_BASE_DN
```

The NAS creates the LDAP provider `ldap.<id>` with base DN `dc=<id>,dc=nas`, binds it only to `application.<id>.access` and `nas_admin`, and starts the local Authentik LDAP outpost on port 1018 (`127.0.0.1:1018` for host services, `192.0.2.1:1018` over the internal sign-in network for isolated containers). LDAP never listens on the LAN. Users bind directly as `cn=<username>,ou=users,dc=<id>,dc=nas` with their Authentik password (or `<password>;<TOTP>` when MFA is set). Every bind is checked live against Authentik, so disabling an account or removing a user from the group stops the next bind immediately. When no enabled application uses `sso: ldap`, the outpost stops and is removed from Authentik.

### Let the proxy send HTTP Basic credentials

For an application that only understands HTTP Basic authentication, give it a route with a single hostname (`auth: {mode: upstream}`) and add `sso: proxy-basic`:

```yaml
identity:
  sso: proxy-basic
  basicRoute: web
```

The NAS creates the proxy provider `proxy.<id>` bound only to `application.<id>.access` and `nas_admin`, starts the local proxy outpost on `127.0.0.1:1019` (reachable only by Caddy and `root`), and configures Caddy to require an Authentik sign-in before forwarding `Authorization: Basic ...` to the application.

Set each user's application credentials in Authentik under **Directory > Users > \<user\> > Attributes**:

```yaml
nas.basic.<id>.username: app-username
nas.basic.<id>.password: app-password
```

If `nas.basic.<id>.password` is absent or empty, Caddy refuses the request with `403`. `nas.basic.<id>.username` defaults to the user's Authentik email address when omitted. Caddy strips any client-supplied `Authorization` header before authentication, removes Authentik headers and cookies before forwarding to the application, and stops the outpost when no enabled application uses `sso: proxy-basic`.

## Let an application create other applications

Some applications start tools for their users, for example a workspace that needs its own Blender for each project. Such an application never gets access to Podman or to the settings of the NAS. You name what it may copy instead:

1. Add the tool as an application of its own and turn it off. It is the template. Its storage needs a directory with its ID in the path, such as `/tank/apps/blender/data`, so that each copy gets its own.
2. Add the grant to the application that may create copies:

```yaml
    grants:
      create:
        - {template: blender, maxInstances: 2}
      use:
        - {service: build-cache, actions: [inspect, start]}
```

`create` lets it create up to `maxInstances` copies of the template, change their title, lower their limits, and stop, start and restart them. `use` lets it see and start an application that belongs to someone else, but never stop or change it. To let it also connect to that application, add a [connection](networking.md).

The application sends its requests to the socket `/run/nas/applications.sock` in its container, in HTTP with JSON:

| Request | Effect |
| --- | --- |
| `GET /v1/applications` | lists the templates and the applications that it may see |
| `POST /v1/applications` | creates a copy: `{"template": "blender", "name": "project-a"}`, with `title` and `resources` if needed |
| `GET /v1/applications/<id>` | shows the state and the addresses of the interfaces |
| `PATCH /v1/applications/<id>` | changes `title` and `resources` |
| `POST /v1/applications/<id>/start`, `/stop`, `/restart` | |

It reaches the interfaces of its copies directly, for example `http://api.<id>.internal:8080/`. A copy cannot open connections to its creator. The NAS answers only while it is unlocked.

A copy is an ordinary application with the ID `<creator>--<name>`. You can edit, stop and remove it like any other. `creator` in its settings names the application that manages it; remove the line to take it over, or name another one to hand it on. A copy that its creator stops keeps its data and its place in the limit until you remove it. If you remove the creator, its copies stay.

## Before you save

If a change gives an application more access than it had, Cockpit lists it and asks first. The list names pages without the sign-in of the NAS, ports open to the local network, access to the internet, to the local network, to single addresses, to ports of the NAS or to other applications, and extra rights such as the network of the NAS, a graphics card or additional capabilities. A new application may use the internet unless you set `network.outboundDefault: deny`, so the list leaves that out. `nas-v2 validate` prints the complete list as `review`. [Networking](networking.md#what-an-isolated-application-can-reach) explains the network settings.

Whoever can edit applications can give an application any of these rights, and so controls the whole NAS. Only members of `nas_admin` can do that. There is no editor with fewer rights.

An application in a container that needs more than the defaults can ask for these in `sandbox.addCapabilities`:

| Value | Allows |
| --- | --- |
| `bind-low-ports` | listen on ports below 1024 |
| `lock-memory` | keep memory out of swap |
| `realtime` | raise its priority |
| `own-files` | change the owner and the mode of its files |
| `switch-user` | start its programs as another user |
| `administer-network` | configure the network of its own container |
| `nested-sandbox` | let a browser such as Chromium start its own sandbox |

A container has none of these rights by itself, whichever runtime it uses. Many images start as `root`, prepare their files and then change to another user. They need `own-files` and `switch-user`, and `bind-low-ports` if they listen on a port below 1024. If the log of an application says `Operation not permitted` or `Permission denied`, look here first. A value that has no effect for the application is refused, with the reason.

A browser needs `nested-sandbox` and a user other than `root` in the container. Never start it with `--no-sandbox`.

### Users of a container

Each application has users of its own on the NAS. `root` in a container is an ordinary user of the NAS that owns nothing, and no application can use the files or the processes of another. The attached storage keeps the owners that the container sees: a file that user 1000 of the container writes belongs to user 1000 on the NAS. Only the users 0 to 65535 exist in a container.

A few applications cannot work this way. For these, set `sandbox.userNamespace: host`:

- a device that only a group of the NAS may open. A graphics card normally works without it.
- a port below 1024 on the network of the NAS (`network.mode: host`)
- `lock-memory` and `realtime`
- storage on a file system that cannot map users, such as NFS. Such an application fails to start with an error about `idmap`.

`root` in the container is then `root` of the NAS, and only the other limits of the container hold it back. Cockpit asks before it accepts this. If the source is a Quadlet file with named volumes, start with a new volume after you change this value: the old one belongs to the previous users.

If the NAS refuses an application because it gets the same range of host users as another one, choose another ID for it. That is rare.

A container still shares the kernel with the NAS. Run a program that you do not trust in a virtual machine.

## What the appliance does with your applications

- A change is applied in one step. If a changed application does not start, all applications return to the version that ran before, and the error names the unit.
- A container has 15 minutes to start, because the first start downloads the image. A container that crashes starts again after ten seconds; set `runtime.restart` to `no` to prevent that. A job that fails waits for its next schedule. In a Compose file `restart` decides, and in a Quadlet file `Restart` and `TimeoutStartSec`.
- A virtual machine is asked to shut down. After three minutes it is powered off.
- After a boot, an application that cannot start stays off and the others run. `nas-doctor` and the alert name it.
- An ID that starts with `nas-` belongs to the appliance and is refused.
- The runtime `systemd` accepts services, sockets and targets, and no unit of the appliance.
- Removing an application removes its containers, its routes and its Authentik groups with their members. Its volumes, its images and `/var/lib/nas-control/apps/<id>/` stay; delete them yourself.
- Turn an application off if it is not needed for a while: the groups then keep their members.

## Update an application

Every night the NAS asks the registries whether the images of your applications have a newer version. The card of the application under **Managed services** then shows what is offered, and **Update** installs it:

1. The NAS downloads the new image while the application still runs.
2. It stops the application and copies its data. A dataset is cloned, which takes a moment and no space. A plain directory is copied, which can take longer and needs the space.
3. The new version starts on the copy. Until its readiness check passes, a browser gets the answer "This application is being updated".
4. If the check fails, the present version starts again with its own data, which the new version never saw.

The desired state then names the image with its digest and the new place of the data, so a later restart cannot change the version.

An update stays in the same major version, and below version 1.0 also in the same second number: 1.4.2 can become 1.5.0, and 0.4.2 only 0.4.3. A tag without a version, such as `latest`, is updated when it stands for a newer build. The card offers a new major version separately. Read its release notes first; the confirmation shows the address that the image names.

An application can be updated this way when all of this is true:

- its runtime is `oci` or `compose`, and each image names its registry and a tag (`docker.io/library/redis:8`, not `redis:8`);
- it always runs, and it has a `readiness` check. Without one, nothing would show that the new version works;
- its data is in V2 storage and not in a named volume of the Compose file;
- no other application writes to the same storage.

The NAS copies every resource that the application may write, except caches. For files that no version converts, such as a photo library, set `onUpdate: share`. Both versions then use the same directory, and only the other data returns after a failed update:

```yaml
storageResources:
  library:
    path: /tank/photos
    stateClass: authoritative
    onUpdate: share
```

To install updates within the same major version every night, set this in the application:

```yaml
updates:
  automatic: true
```

A failed automatic update sends an alert and is not tried again until another version appears.

After an update the previous data stays, so that you can go back: put the previous `image`, `path` and `dataset` into the desired state together, never only one of them. What the application wrote since the update is then not visible. The next update removes the copy before the last one. It never removes the place that you chose yourself; delete that one when you do not need it any more.

The routes of the application are closed during an update, but a port that it opens itself (`listeners`) is not. What a client writes there before the check passes is lost if the previous version returns.

On the command line, `nas-managed-services-control check-updates` asks the registries now, and `nas-managed-services-control update-application ID` updates one application; `--major` accepts a new major version.

## Back up the data of an application

A storage resource with `backup: {enabled: true}` is part of the system backup. A database that runs must not be copied file by file. Either give all its files one dataset and set `consistency: snapshot`, or use a dump. [State, cache and scratch data](backups.md#state-cache-and-scratch-data-of-an-application) explains the difference, and how to restore. For a dump, set `consistency: native-dump` for its resource, and add two things:

- a second storage resource with `stateClass: derived` for the dump. Its path is a directory directly under `nas.backup.stagingPath` with the name of the resource, for example `/var/lib/nas-backup/staging/photos-dump` for the resource `photos-dump`;
- one job (`workload.kind: job`) that reads the first resource and writes the dump into the second. The backup starts it, saves the dump, and removes it afterwards.

## Read the state of an application

A card under **Managed services** in Cockpit answers four questions separately:

- **Runtime**: what runs now.
- **Policy**: the mode that you chose.
- **Settings**: whether your last saved change is in effect. *Not published* and *Not applied* mean that it is not; after a restart this is normal until the NAS has started the applications. *Partly in effect* means that a unit does not have the state it must have.
- **Health**: *Healthy* only after a readiness check passed, or after the last run of a job succeeded. *Not checked* is no fault: the application has no readiness check, or it is idle.

Below them stands one sentence for each problem, for example a unit that used up its start attempts. Such a unit does not start again by itself: repair the cause, run `sudo systemctl reset-failed UNIT`, and start the application again.

An application does not start without its credentials, and not with an empty one. The sentence then names the credential, never its value, and what to do:

- *is locked*: unlock the NAS.
- *is missing*, *is empty* or *is not a file*: correct the path in the application, or run `sudo nas-secrets activate` to write the credentials again.

`nas-doctor` and `nas-managed-services-control status` say the same. A running application gets a new value of a credential at its next start.
