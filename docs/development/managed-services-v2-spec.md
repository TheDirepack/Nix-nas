# Managed Services V2 specification

This is the contract for applications. The [JSON Schema](../../schemas/managed-services-v3.schema.json) defines the fields; this page defines their meaning. "V2" names the architecture; the documents have `schemaVersion: 3`. The [examples](../../spec/managed-services/examples/) are part of the tests.

## 1. Purpose

An administrator describes an application once, and V2 configures the systems that run it. V2 is a compiler that runs and exits. It is not a supervisor, a scheduler, a proxy or an identity service.

| Concern | Owner |
|---|---|
| Users, groups, MFA, assignments | Authentik |
| Sign-in and authorization of a request | Caddy with Authentik |
| Processes and timers | systemd, Podman, libvirt |
| Networks and ports | Podman and firewalld |
| Files and their access rules | CopyParty |
| Backups and snapshots | Hangar with Restic, and ZFS |
| Settings of an application | the application |

Rules:

1. **Applications are data.** No code may test the name of an application. A new application needs a document and its own configuration. New code is right only for a runtime or platform ability that others can use too.
2. **One schema.** The Cockpit editor is generated from the schema that validates the document. There are no forms for single applications.
3. **No resident controller.** V2 runs when an administrator saves or applies, when a watched source changes, and when the protected services start.
4. **Only applications.** A service is something that an administrator can turn off, replace or add. The seed holds CopyParty, Syncthing, Vaultwarden and the UPS web interface. The appliance's own services, timers and pages are plain NixOS configuration.

## 2. Files

### 2.1 Desired state

Canonical mutable authority, a directory with one file per application:

```text
/var/lib/nas-control/services/
  photos.yaml
  music.yaml
  shared.yaml
```

Each file is a V3 document with its own `schemaVersion`. The name is `<application>.yaml`, with lowercase letters, digits and hyphens. All other names are rejected, except for hidden files and `~` backup files, which are ignored.

The files are one desired state:

- An application file holds its services and the storage resources, credentials and network profiles that only they use. `shared.yaml` holds resources that several applications use. This is a convention; the compiler accepts an entry in any file.
- A file can refer to entries in other files.
- An entry has one owner. If two files define the same service, resource, credential or profile, the desired state is rejected.
- The files share one limit for size and YAML nodes. An anchor works only in its own file.
- The revision covers every file: it is the SHA-256 of the output of `sha256sum *.yaml` in the C locale. Git history records all files in one commit, and a rollback restores all of them.
- The control plane renames a one-file change into place. It publishes a change of several files as one directory swap, so a reader never sees half of a change.

The authority can also be one YAML file. The revision is then the SHA-256 of its bytes. An appliance from before the split keeps its `services.yaml` content this way until an administrator runs `nas-managed-services-control split REVISION`.

The files are YAML 1.2. The shipped files are written once, when no desired state exists. Nix never writes them again.

### 2.2 Other files

| Path | Content |
|---|---|
| `/etc/nas-control/managed-services-v3.schema.json` | JSON Schema 2020-12. Its defaults are annotations; the normalizer applies them. |
| `/etc/nas-control/platform-capabilities.json`, `/run/nas-control/platform-capabilities.json` | What the host offers, such as `podman`, `kvm` or `zfs-mounted`, and the live result of the probe. An application names what it needs in `requiresCapabilities`. This is not a permission of a user. |
| `/run/nas-control/effective.json` | The compiled result. It is derived, never a source. |

## 3. Processing

1. Parse strictly; reject duplicate keys.
2. Validate against the schema and apply the defaults.
3. Check the meaning: references, dependency cycles, paths, ports, routes, devices, host capabilities.
4. Compile one effective document and the native configuration.
5. Validate the native configuration where a tool exists.
6. Publish it as a generation, and reload only what changed.
7. Restore the previous generation if a step fails, and report the reason.

V2 checks configurations. It does not check users, groups or sessions.

## 4. Authorization

Every service gets the capability `application.<service>.access`. A service with several levels of permission declares more:

```yaml
authorization:
  capabilities:
    - id: admin
      title: Application administration
```

V2 creates one Authentik group for each capability and never assigns a user to it. Routes, listeners, storage and timers get no capabilities of their own.

For a route with `auth.mode: identity`, Caddy:

1. removes identity headers that the client sent;
2. signs the user in through Authentik;
3. checks the capability that the route names, and refuses the request without it;
4. wakes an on-demand service;
5. forwards the request with the headers from Authentik.

`/` leads to the application list of Authentik, which follows the same groups; Cockpit lists all applications. With `auth.mode: upstream` the application checks its own users or keys.

## 5. Workloads

`workload.kind` is one of:

- `daemon`: runs all the time (`activation: persistent`), or starts on a request and stops after `idleSeconds` (`activation: on-demand`). The wake is a socket that Caddy opens after the authorization. It receives a service name only.
- `job`: runs once, or on its `schedules` (`calendar` or `intervalSeconds`, with `randomizedDelaySeconds`). It becomes a oneshot unit and a timer. A job is not started again after a failure unless it sets `restart`.
- `session`: a disposable container for one use. Needs the runtime `oci`. The caller authorizes the user.

There are no hooks before or after a start. Use a job and a dependency.

### 5.1 Expected units and recovery

The systemd projection's `startUnits` is the only start authority for enabled
V2 workloads: persistent owners, on-demand activation sockets, and job timers.
It also lists the generated source-watch `.path` units that report desired-state
source changes; they are not workloads. It never contains a job owner, an on-demand owner, or a disabled (`off`)
service. Readiness gates are listed in `startUnits` but are not separately
recovered.

Every reconcile, including an unchanged one, queues `systemctl --no-block start`
for each expected unit that is cleanly `inactive`, together with that owner's
readiness gate. This happens after the transactional apply has committed, or
when it is a no-op. Queueing is recovery only, not a readiness result. It never
waits, resets, rolls back, or rejects the apply. Failed, transitional, or
unqueryable units keep their state and are reported as diagnostics. V2 status
and the systemd journal report what each queued unit actually did. A running
owner's gate is not rerun. A stopped owner's gate is queued with it even if
the gate failed: that failure described the stopped instance, and dependents
`Require=` the gate anyway. Recovery bounds each probe and its whole pass;
units it could not probe in time are reported, not queued.

`nas-protected-services.target` wants the reconcile, so whenever the target
starts, every expected V2 unit is restored. That includes secret activation,
secret-activation rollback, protected restart, and first-start completion.
Setup and secret activation therefore keep no unit lists of their own. A
workload that fails to start is a V2 status failure, not a secret-activation
failure.

Generated workload owners (Python, OCI/Quadlet, VM, Compose aggregates
and each container of a Compose application), on-demand activation
sockets, and managed job timers are protected services. Each has
`PartOf=nas-protected-services.target` and
`ConditionPathExists=/run/nas-secrets/ready`. They stop with the target and
never start while locked. A trigger left running could otherwise start its
workload, and with it the workload's dependencies, after the member stops
completed. `PartOf=` is not transitive, and an aggregate's condition is checked
only after its `Requires=` entries start, so Compose children carry the policy
themselves. Recovery restores expected timers and sockets like any other start
unit.

Before secrets are moved or removed, secret stop and swap wait for every member
of the target (systemd `ConsistsOf`), because the target's own stop job can
complete before its members finish stopping. These stop jobs are irreversible
(`--job-mode=replace-irreversibly`), so a start queued meanwhile by a timer, an
`OnFailure=` handler or any other caller is refused rather than restarting
members over the secrets being swapped. A start queued after the stops finished
is not refused, and secret stop removes the ready marker first for that reason.
A swap keeps the old tree for rollback, so it re-checks the target and every
member once the old tree has moved aside and rolls back if any of them started.
Units
that NixOS owns keep their NixOS lifecycle declarations; V2 adds only explicit
drop-in policy to them. Transient session targets are not part of the target,
because restarting a target cannot recreate their instances.

The status gives `milestones` for each service (`published`, `applied`, `converged`, `healthy`; each `yes`, `no` or `unknown`) and `problems`, one sentence for each unit that was skipped, refused, failed or used up its start attempts, or for a definition that did not take effect. `converged` covers the units in `startUnits` only. `healthy` is `yes` only after a readiness gate passed for the running instance, or after a successful run of a job. [The architecture](architecture.md#how-far-a-change-of-an-application-got) says what of this survives a restart.

### 5.2 Dependencies

```yaml
dependencies:
  - service: database
    condition: ready
```

`started` waits for the activation, `ready` for the readiness probes, `completed` for the success of a job. Dependencies work across runtimes, because each runtime ends in systemd units.

### 5.3 Readiness

```yaml
readiness:
  timeoutSeconds: 60
  intervalMilliseconds: 500
  probes:
    - type: http
      url: http://127.0.0.1:8080/health
```

A probe checks a systemd unit, a TCP port, an HTTP status or a path. Probes run in the network of the host. An apply runs the gate of a service that it starts or whose probes changed, and a failed gate rejects the change. A service that did not change is not probed again.

## 6. Runtimes

The schema accepts six runtime types. The VM test runs three of them on an installed NAS:

| Runtime | Runs in the VM test | Otherwise |
| --- | --- | --- |
| `systemd` | CopyParty, Syncthing, Vaultwarden | |
| `oci` | A daemon and a scheduled job: start, change, failed change, removal, lock and unlock | `session` is only projected |
| `python` | A daemon, built without a network | The installation of packages is only projected |
| `quadlet` | No | Projected; the Quadlet generator checks the unit |
| `compose` | No | Projected; the Quadlet generator checks the units |
| `vm` | No | Projected; `virsh` is a stand-in |

"Projected" means that Go tests compile the document and compare or validate the
units, but start nothing. V2 treats these types like the others: it validates,
applies, checks the readiness and rolls back. Nobody has shown that such an
application starts, stops with a lock, and survives an update, so try it on the
NAS and give it a readiness probe. A host without the needed program refuses the
apply and keeps the applied generation. A type that the schema does not name is
refused before anything changes.

### 6.1 systemd

```yaml
runtime:
  type: systemd
  unit: existing.service
```

For a unit that NixOS already packages.

A document may adopt a unit only if the appliance does not own it. The compiler refuses (`runtime-unit`) a unit that is reserved for the appliance: the init system (`systemd-*`, `dbus`, `getty@`, the boot targets), remote access and network control (`sshd`, `firewalld`, `nftables`, `network*`), the reverse proxy (`caddy`), Cockpit, PostgreSQL, Podman's own service, ZFS (`zfs-*`, Sanoid, Syncoid), Authentik, monitoring and notifications (Telegraf, VictoriaMetrics, vmalert, Alertmanager, Grafana, ntfy), backups (`hangar-*`), libvirt, the UPS daemon, and every unit whose name starts with `nas-`. A unit in the `nas-v2-` namespace is generated by V2 and is never adopted. The projection and the reconciler apply the same rule (`workloadrule.Owned`) before they write a drop-in for, start or stop any unit, so a hand-edited projection cannot reach a reserved unit either. The rule is GOBRA-V2P-12.

One service names one unit that owns its lifecycle. Model independently ordered work as separate services, or name a systemd target.

There is no runtime for a bare host command. A host program that needs a service
is a NixOS unit, which a document adopts with `type: systemd`. Everything else
runs in a container: `python` for a Python program, `oci` for an image.

### 6.2 python

A Python application is a source directory. V2 builds an image from it and runs
that image through the same projection as an `oci` service, so storage,
credentials, network, limits and sandbox behave the same.

```yaml
runtime:
  type: python
  entrypoint:
    module: example.server
```

| Field | Default | Meaning |
| --- | --- | --- |
| `entrypoint` | required | `module`, or `script` as a path within the source, and `args` |
| `source` | `/var/lib/nas-control/apps/<id>/src` | a directory below the application's own root |
| `image` | `docker.io/library/python:3-slim` | base image; the default follows the latest stable Python |
| `requireHashes` | `true` | `requirements.txt` must carry a hash for each package |
| `uid`, `gid` | `65534` | never `0`; writable storage needs a `uid` of its own |
| `environment` | empty | variables for the process |
| `restart` | `on-failure` | `no`, `on-failure` or `always` |

Dependencies come from `uv.lock` with `pyproject.toml`, or from
`requirements.txt`. A `pyproject.toml` alone is refused, because it does not pin
what is installed.

The image is built by `nas-v2-<id>-build.service` before each start. An
unchanged source reuses the cached layers, and the build picks up a newer base
image if the registry can be reached. A build has 900 seconds, which the apply
budget includes. The service ID `<id>-build` is refused next to a Python service
`<id>`, because it would take the name of that unit. V2 watches the source: a
change restarts the application with a new image. A link that leaves the source,
or a file that is not regular, is refused.

The container runs without capabilities and with the read-only root of the
`strict` sandbox. The first build of an application needs a network.

### 6.3 quadlet

```yaml
runtime:
  type: quadlet
  source: /var/lib/nas-control/apps/example/example.container
```

The native Quadlet describes the container itself, in every sandbox mode only
with the keys listed in `quadletSourceKeys` (`internal/appsource/quadlet.go`).
A key outside the list is refused, among them `Exec*` in `[Service]`,
`PodmanArgs`, `GlobalArgs`, `ContainersConfModule`, `Pod`, `AddDevice`,
`AddCapability`, `EnvironmentFile` and `Secret`. `Volume=` takes a named volume,
never a host path. A continuation line may not look like a key, a section or a
comment, because systemd and Podman could read it differently.

V2 adds storage, network, devices, limits and the sandbox.

Generated `Volume=` and `Tmpfs=` values are written verbatim: Quadlet forwards those keys to Podman without removing surrounding quotes, which Podman rejects. The projector therefore emits them unquoted and doubles `%` and `$`, because systemd expands both in the generated `ExecStart=`. `AddDevice=` uses Quadlet's word-list parser and must quote each mapping to preserve spaces and embedded quotes. Keys that Quadlet does unquote (`EnvironmentFile=`, `PodmanArgs=`) and keys whose parser tolerates quoting (`Image=`, `Exec=`, `PublishPort=`) keep their existing form. Do not add quotes to verbatim keys to "escape" a path; fail closed instead if a future value cannot be represented.

### 6.4 compose

```yaml
runtime:
  type: compose
  source: /var/lib/nas-control/apps/example/compose.yaml
```

The Compose file describes the containers. V2 reads it into typed values
(`internal/appsource/compose.go`) and writes one Quadlet container
`nas-v2-<id>-<service>` for each Compose service, and one volume
`nas-v2-<id>-<volume>` for each named volume. No Compose provider runs.

A field that the types do not have is refused, in every sandbox mode. That is
so for ports, networks, bind mounts, devices, added capabilities, limits,
driver options, `env_file`, `extends`, `include`, `secrets` and `configs`; the
V2 document declares what they are for. Interpolation is refused, because V2 has
no environment to take a value from. `$$` stands for `$`.

- The containers share the network of the application and find each other by
  their Compose service name. `isolated` is the default, as for `oci`.
- `depends_on` orders the units. `service_healthy` waits for the healthcheck of
  the other container, and `service_completed_successfully` runs it once.
- Each container gets the sandbox and the limits of the V2 document. The strict
  sandbox refuses a source that sets `read_only`, `cap_drop`, `security_opt` or
  `tmpfs`.
- Storage, credentials and accelerators name their container in `target`,
  routes and listeners in `runtimeTarget`. A name that the source does not
  define is refused.

### 6.5 vm

```yaml
runtime:
  type: vm
  source: /var/lib/nas-control/apps/example/domain.xml
```

The domain XML describes the machine. V2 adds storage attachments (virtiofs) and PCI devices. It never deletes a disk of a machine.

The domain is named after the service, `<id>` or `nas-v2-<id>`, so V2 cannot stop
another owner's machine. Host devices, host directories, QEMU arguments, an
emulator or script path, security labels and block devices are refused in the
XML; attach storage and PCI devices in V2. No path in the XML may lie in or
contain a protected directory (GOBRA-V2P-15). The backing file that a disk image
names in its own header is not checked.

### 6.6 oci

An image and its arguments, for a persistent service, a job or a session. V2 writes the Quadlet file itself.

## 7. Devices

```yaml
resources:
  accelerators:
    - kind: gpu
      vendor: any
      quantity: 1
      required: false
      mode: shared
```

A container gets the device through CDI or a device node, a systemd unit through a device rule. A Compose application names the container in `target`. A virtual machine needs `mode: passthrough` and an explicit PCI device; V2 never chooses a GPU to detach. With `required: false` the application starts without a GPU.

## 8. Limits and sandbox

`resources` limits CPU, memory and the number of processes. `sandbox` sets a read-only root, temporary file systems, writable paths and capabilities. The runtimes `python` and `oci` use the mode `strict` by default. The others use `inherit`, which keeps what the unit or the source says.

`addCapabilities` takes classes, not names of Linux capabilities
(`workloadrule.Grants`, GOBRA-V2P-16):

| Class | Capabilities | Available to |
| --- | --- | --- |
| `bind-low-ports` | `CAP_NET_BIND_SERVICE` | every runtime; a container on the host network needs `userNamespace: host` |
| `lock-memory` | `CAP_IPC_LOCK` | `systemd`, and containers with `userNamespace: host` |
| `realtime` | `CAP_SYS_NICE` | `systemd`, and containers with `userNamespace: host` |
| `own-files` | `CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_FOWNER`, `CAP_FSETID` | containers |
| `switch-user` | `CAP_KILL`, `CAP_SETGID`, `CAP_SETUID` | containers |
| `administer-network` | `CAP_NET_ADMIN`, `CAP_NET_RAW` | containers with an `isolated` network |
| `nested-sandbox` | `CAP_SYS_CHROOT` | containers |

The schema refuses every other value. A class that the runtime cannot have, a
class that would have no effect, and a class of a `systemd` unit with the mode
`inherit` are refused with `capability-grant`. The kernel asks for
`CAP_IPC_LOCK` and `CAP_SYS_NICE` in the user namespace of the host, so a
container with users of its own cannot use them.
No class contains a capability that owns the host, such as `CAP_SYS_ADMIN`; a
program that needs one belongs in the NixOS configuration.

### 8.1 What isolates a container

Podman runs as root, but the users of a container are not those of the NAS.
This is the profile of `oci` and `python` in the mode `strict`. `quadlet` and
`compose` have the same, except that their source decides about the read-only
root, `tmpfs` and `no-new-privileges`:

| Boundary | State |
| --- | --- |
| Users | A user namespace with 65536 host users and groups that nothing else has (8.2). `python` runs as `runtime.uid`, never as 0 |
| Capabilities | None, plus `addCapabilities`, less `dropCapabilities` |
| System calls | Podman's default seccomp filter |
| Privileges | `no-new-privileges`, unless `noNewPrivileges: false` |
| Files | Read-only root. Writable are only `tmpfs` and attached storage; a container with `writablePaths` is refused |
| Namespaces | PID, IPC, UTS and mount namespaces of its own; a network of its own unless `mode: host` |
| Sockets and devices | No Podman socket and no host devices, except a declared accelerator |
| Limits | `resources` as cgroup limits; without them only Podman's defaults apply |

A process that leaves its container is an unprivileged user of the NAS without
capabilities. A flaw in the kernel can still make it root. The VM test checks
this profile on two running containers.

There is no switch for a privileged container.

### 8.2 Users of a container

`sandbox.userNamespace` is `private` (the default for every container) or
`host`. It is independent of `mode`, and refused for `systemd` and `vm`.

With `private`, the IDs 0–65535 of the container are the host IDs
`FIRST`–`FIRST+65535` (`UIDMap=`, `GIDMap=`; for a session `--uidmap`,
`--gidmap`). `FIRST` follows from the SHA-256 of the application name alone
(`workloadrule.HostIDs`, GOBRA-V2P-17), so it survives every other change. All
containers and sessions of one application share the range. The 15104 ranges lie
in 889192448–1879048191, above the subordinate IDs of accounts and the build
users of Nix. A NixOS assertion keeps accounts out. If two names select one
range, the document is refused with `user-namespace-conflict`; with 20
applications the chance is about 1 %.

Podman's `UserNS=auto` was not used: it hands out ranges when a container
starts, so a range is neither stable nor known in advance.

Every attached path, credential file and Compose volume is an idmapped mount.
The files therefore have the same owners on disk as in the container, and
backups, restores, shares and `runtime.uid` do not depend on `FIRST`. Owners
above 65535 appear as `nobody` and cannot be used. ZFS supports such mounts
since OpenZFS 2.2. If a file system does not, as NFS, the container does not
start, and the application needs `host`. A named volume in a Quadlet source is
passed on unchanged: Podman gives it to the range of the application, so a change
of `userNamespace` needs a new volume.

`host` makes root in the container the root user of the NAS. The review lists it.
Reasons to choose it are a device node that only a group of the NAS may open, a
port below 1024 on the host network, and the classes `lock-memory` and
`realtime`. The network mode `host` works with both values. With `private` such
an application is no longer root for the guard of the loopback ports.

### 8.3 Programs with a sandbox of their own

A container may create nested user namespaces. Chromium also needs `chroot`,
which Podman's seccomp filter allows only with `CAP_SYS_CHROOT`: the class
`nested-sandbox`. It must run as a user other than root. Never use
`--no-sandbox`: without the class, Chromium refuses to start. A sandbox that
mounts a new `/proc`, such as `bubblewrap --proc`, does not work. The VM test
runs Chromium with and without the class.

## 9. Storage

```yaml
storageResources:
  projects:
    path: /tank/projects
    dataset: tank/projects
    stateClass: authoritative
    capabilities: [read, write]
    backup:
      enabled: true
      consistency: zfs-snapshot
    fileBrowser:
      visible: true

services:
  editor:
    storage:
      - resource: projects
        mountPath: /workspace
        access: write
```

`stateClass` is `authoritative`, `derived`, `cache` or `ephemeral`. The last two are not backed up. `backup.consistency` is `filesystem`, `zfs-snapshot`, `native-dump` or `none`; the job NAS of Hangar stores the compiled list. CopyParty can show a resource, and keeps its own access rules.

The compiled list names for each resource the containers that write it (`writers`) with their images. The recovery set adds the build of each image. `nas-v2 control restore-data` compares both with the applied state (`restorerule`, `appbackup.Restore`) and moves `path` and `dataset` of the resource to a new place.

`onUpdate` is `copy` (default) or `share`. `nas-v2 control update-application` gives a new version a copy of every `authoritative` or `derived` resource that the application may write, and leaves a shared one in place. It writes the new image and the new places in one edit. `runtime.images` of a Compose application replaces images of its source by container; the update writes it, and the source stays unchanged. `updates.automatic` lets the nightly check install what stays in the same major version.

Paths of the appliance and of the system, such as `/etc`, `/nix`, `/run` and the control plane, cannot be attached.

## 10. Credentials

A document names files, never values. The files normally come from `/run/nas-secrets`:

```yaml
credentials:
  app-env:
    path: /run/nas-secrets/app.env
    required: true
```

A service gets a credential as a file or as an environment file. Its unit has an `AssertFileNotEmpty=` for each required one, so it does not start with a missing or empty file. The unit is skipped, not failed, while the NAS is locked. `nas-v2 control status` names the credential in `problems` and never reads its content; `nas-doctor` and Cockpit show that text.

`files` holds small configuration files without secrets, with their content in the document. V2 writes them into the generation and mounts them read-only.

## 11. Networks

```yaml
network:
  mode: isolated
  outboundDefault: deny
  lanAccess: false
  allowedHostPorts:
    - 8080
  allowedEgress:
    - cidr: 0.0.0.0/0
      ports:
        - 443
```

Modes:

- `host`;
- `isolated`;
- `none`.

The address of the destination decides what an isolated workload reaches, not
the port of the NAS: on a home network the internet and the devices are behind
the same one. `firewallrule.LocalBlocks` lists the IPv4 addresses that are not
public (GOBRA-FW-06).

| `outboundDefault` | `lanAccess` | public IPv4 | local IPv4 | IPv6 |
|---|---|---|---|---|
| `allow` (default) | `false` (default) | yes | no | no |
| `allow` | `true` | yes | yes | yes |
| `deny` | `true` | no | yes | no |
| `deny` | `false` | no | no | no |

`allowedEgress` opens its destinations in every row, also inside the local
ranges. No setting here opens the NAS itself or another application; section 11.1
describes connections between applications. V2 networks have
no IPv6; the last column is for a workload that adds an address on its own.

Podman's default network has a zone and policies of its own in the same
projection, with the first row and port 53 of the host. Image builds and
containers that an administrator starts by hand use it.

`allowedHostPorts` opens host ports to an isolated workload over both TCP and
UDP. It may include the web front door (80 and 443) so a workload can reach
Caddy, but never SSH (22) or mDNS (5353); either is rejected with
`network-policy`.

Podman's resolver answers on the host end of the bridge. V2 opens port 53 of the
host to a workload that may reach other networks, and to a Compose application,
whose containers use it to find each other. On a network without egress the
resolver answers only for containers.

Podman's internal networks publish no port. A workload that may reach nothing
but has a route or a listener therefore gets a normal bridge. It has no default
route, unless a listener has clients on other networks, and its resolver gets no
server to ask. The firewalld policies drop everything else that it sends.

Those policies select a workload by the zone of its bridge. Netavark would put
the subnet of each network into firewalld's `trusted` zone, which wins over that
zone, so the appliance runs Netavark without access to the system bus.

Neither firewalld nor the isolation of Netavark looks at a connection that Podman
redirected to a published port. The chain `published-ports` of
`nas-loopback-guard` therefore drops such connections when they come from a
container.

Direct OCI, Python, Quadlet and Compose services default to `isolated`, including when a
`network` block omits `mode`. Rootful containers on the host network share the
loopback interface with control-plane listeners, so `host` must be requested
explicitly. With `sandbox.userNamespace: host` such a container has the same
loopback reach as a root process.
Adopted `systemd` services keep `host` as their default.

### 11.1 Connections between applications

```yaml
services:
  search:
    interfaces:
      api: {protocol: tcp, port: 8080}
  assistant:
    connections:
      - {service: search, interface: api}
```

`interfaces` names ports of a container, and `connections` asks for one of them.
In a Compose application both need `runtimeTarget`. Without a connection nothing
is open. An administrator writes both sides, so the two documents are the grant;
a connection is an object, so that a separate grant (#139) can be added to it.

Both sides need a managed container runtime with the mode `isolated` and no VLAN,
and no session (`connection-network`). The compiler also refuses a connection of an
application to itself (`connection-self`), the same one twice
(`connection-duplicate`), an application or interface that does not exist
(`missing-reference`), and an enabled application that is connected to a disabled
one (`connection-disabled`). `workloadrule.Connect` and `Flows` decide this
(GOBRA-V2P-18).

An application with interfaces gets a second Podman network, `nas-v2.ifc-ID`. It
is internal: no default route, no published port and no NAT. The containers that offer an
interface join it, and so do the containers that are connected to one. Podman's
resolver answers there to `INTERFACE.ID.internal`. The network has no server for
other names, because Podman would send it all other questions of the callers too. A new caller does not
restart the target. The network goes away with its last container.

Containers on one bridge exchange frames that firewalld does not see. The
nftables table `bridge nas-connections` filters them, and drops what it does not
list. It knows a container by the name of its host interface
(`host_interface_name`), which the container cannot change, and not by its
address. For each connection it admits ARP between the two, new packets to the
port of the interface, and answers. `connections.nft` holds the whole table. The
apply loads it in one step before it starts or stops a container, and so does a
rollback. A removed connection also ends open sessions. firewalld closes the
bridge to the host, except port 53, and to every other network.

A connection is no dependency. It does not start or wake the target.

### 11.2 Grants: applications that create and start others

```yaml
services:
  desk:
    grants:
      create:
        - {template: tool, maxInstances: 2}
      use:
        - {service: cache, actions: [inspect, start]}
  tool:
    enabled: false
```

An application with `grants` finds the socket `/run/nas/applications.sock` in its
container; a Compose application names the container in `grants.runtimeTarget`.
The socket is the identity: `nas-application-api@ID.socket` listens in a directory
that only the container of this application gets. The program behind it reads the
grants from the desired state with every request, so a grant that was removed is
gone with the next one. It answers only while the NAS is unlocked.

| Request | Meaning |
|---|---|
| `GET /v1/applications` | the templates with their limits, and every application that the caller may see |
| `POST /v1/applications` | `{"template", "name", "title", "resources"}` creates `CALLER--NAME` |
| `GET /v1/applications/ID` | state and interfaces |
| `PATCH /v1/applications/ID` | `{"title", "resources"}` |
| `POST /v1/applications/ID/start`, `/stop`, `/restart` | |

`grantrule` decides (GOBRA-V2P-19). The creator is the field `creator` of the new
application, written in the same step as the application itself. It is direct: what
a creation creates belongs to the creation. An administrator may change the field.
Without an owner or a grant the answer is 404, whether the application exists or
not. `inspect` and `start` in `use` never open more than that.

A template is any application with the runtime `oci`, usually one that is off. The
copy gets everything except `grants`: a creation has no grants until an
administrator adds them. Each part of a storage path, a dataset, a route path or a
hostname that is the ID of the template becomes the ID of the copy. Storage that the
copy writes needs such a part. The program creates the directory or the dataset with
the owner, the mode and the settings of the template's. Credentials and network
profiles are used as they are. The creator may set the title and lower the limits
`cpuQuotaPercent`, `memoryHighBytes`, `memoryMaxBytes` and `pidsMax`.

Requests need no ID of their own, because each names its result: a repeated
`POST` finds the application of the first one, applies it if that did not end, and
starts nothing twice. `stop` turns the application off in the desired state. Its data and
its definition stay and count for `maxInstances`; only an administrator removes
them. A change that cannot be applied is taken back like any other.

A creator is on the network `nas-v2.own-ID` from its start, and its creations with
interfaces join it. The table `nas-connections` opens only the way from the creator to
those interfaces. A creation therefore neither restarts its creator nor reaches it, and
no port of the host is opened. An existing application is reached through
`connections` as before.

## 12. Listeners

A listener is a TCP or UDP port that clients reach without the proxy, such as Syncthing's.

```yaml
listeners:
  sync:
    protocol: tcp
    exposure:
      port: 22000
    firewall: true
```

Range example:

```yaml
listeners:
  tftp-response:
    protocol: udp
    exposure:
      start: 50000
      end: 50100
    firewall: true
```

The appliance management ports (22/tcp, 80/tcp, 443/tcp, 443/udp and 5353/udp)
are never available to a listener: an `exposure` that includes one is rejected
with `listener-reserved`, and so is a `targetPort` naming one on the host
network, where remapping becomes a firewalld forward to a host port. The ports
1000 to 1019 are reserved for publications (section 13), for the networks
beside the LAN (section 12.1) and for the sign-in of containers and outposts (section 13.1). In an
isolated network `targetPort` is the container's own port and is unrestricted.

The configuration of the appliance names the ports of its other services. An
application that takes one of them with a listener, or on the network of the
host with the target of a route, is rejected with `port-reserved`. A route of an
adopted `systemd` unit is exempt, because the unit can be that service.

After a boot such an application is left out instead, and so is every
application that depends on one that is left out.

Listeners use TCP or UDP. An exposed port is in 1–65535. A range has
inclusive, ordered bounds. Only a single-port exposure can remap to a target
port.

### 12.1 Networks

`networks` of a listener or a route lists the networks on which clients reach it.
The default is `[lan]`. The other names come from `nas.networking.overlays`; the
platform inventory hands them to the compiler, which puts them into
`derived.networks`. An unknown name is refused with `network-unknown`, and after a
boot such an application is left out like one that lacks a capability.

Each network has an ID: 1 for the LAN, 2 to 15 for the others. It selects

- the mark that the firewalld zone of the network sets on its packets
  (`ID << 28`). The nftables table `inet nas-published` admits a connection that
  Podman redirected only with the mark of a network that the listener names.
  Without a mark, so from an interface in no zone of the appliance, it drops it.
  The LAN reaches every port that no listener withholds from it;
- the port of Caddy, 1000 + ID (`firewallrule.Door`). The firewall leads port 443
  of the network there. A route matches only the ports of its networks, so the
  interface decides and no address of a client.

`firewall: false` closes a listener on every network. The schema version stays 3:
the field is optional, and its default is what version 3 did before.

## 13. Routes

```yaml
routes:
  web:
    target:
      type: http
      port: 3000
    exposure:
      type: path
      paths:
        - /app/
    auth:
      mode: identity
      capability: access
    proxy:
      stripPrefix: /app
    portal:
      visible: true
      category: Applications
      icon: app
```

For an isolated container, `target.port` is the port **inside the container**.
V2 publishes it for Caddy at a loopback address of its own,
`127.128.0.0/9` port 1000, which is a hash of the service, the container and the
port (`appspec.Publication`). Applications may therefore listen on the same
container port, and an address stays the same across applies. `target.host` must
be a loopback name, and `unix-http` is refused (`route-target`). Two
publications with the same address are refused (`publication-conflict`), which a
renamed service solves. A readiness probe names the container port as well, and
runs against the publication.

An unprivileged process cannot bind port 1000, and `nas-loopback-guard` lets
only root and Caddy connect to a publication or, past it, to the address of the
container. For every other runtime `target` is the address on the host.

On the appliance's own site the paths `/`, `/identity`, `/flows`, `/setup`,
`/settings`, `/unlock`, `/cockpit`, `/metrics`, `/victoriametrics`, `/alerts`,
`/notifications`, `/mcp`, `/.well-known/oauth-protected-resource` and everything beneath the named ones belong to the appliance; a route that claims one is rejected with `route-reserved`. A disabled
service reserves neither paths nor ports.

Routes support several paths, host names, WebSockets, Unix sockets, HTTPS upstreams, changed path prefixes, and request and response headers. `proxy.stripPrefix` removes a prefix before the request reaches the application, and `proxy.addPrefix` then puts one in front, also in the `Destination` header of WebDAV. `portal` describes the entry in the lists of applications. A route with a host name cannot use `mode: identity`, because Authentik signs users in only on the name of the NAS.

### 13.1 Sign-in of an application

```yaml
identity:
  sso: oidc
  callbackPaths: [/vault/identity/connect/oidc-signin]
  environment:
    issuer: SSO_AUTHORITY
    clientId: SSO_CLIENT_ID
    clientSecret: SSO_CLIENT_SECRET
```

[ADR-0008](adr-0008-application-sign-in.md) gives the reasons. From this block V2 derives, for an enabled service:

- the provider and the application `sso-<service>` in the blueprint of Authentik, bound to `application.<service>.access` and `nas_admin`;
- one strict redirect address for each callback path and each route of the service that answers there. A path that no route serves is refused (`sign-in-callback`);
- the client secret, HMAC-SHA-256 of `application-sign-in-key` over the name of the provider;
- the file `sign-in/<service>.<hash>.env` in the secret tree under `/run`, attached to the service as an environment file. It is written before a generation is published. An older file stays until the NAS is locked, because a rollback needs it.

Refused are virtual machines (`sign-in-runtime`), sessions (`sign-in-workload`), VLANs and `network.mode: none` (`sign-in-network`), and two values with the same variable or with one of the variables for the certificate authority (`sign-in-environment`). A Compose service names its container in `target`; no other service may have one (`compose-target`).

An isolated container cannot reach the site of the NAS, so the one that signs
users in joins a second network, `nas-v2.sign-in`:

- It is internal and has no resolver. Its range is `192.0.2.0/24`, which is
  reserved for documentation, and the host has `192.0.2.1`. A line in the hosts
  file of the container leads the public name there.
- firewalld leads the public port of the NAS to port 1016
  (`firewallrule.SignInDoor`, GOBRA-FW-09) and drops everything else to the host.
  Caddy serves only `application/o/` of Authentik on this port.
- The name of its bridge starts with `nv2i`, so the table `nas-connections` of
  section 11.1 drops every frame between two of its containers.

Every container that signs users in gets `/run/nas-caddy-ca/ca-bundle.crt` as
`/etc/nas-ca-bundle.crt`, and four common variables name it.

The compiler gets the public name from the platform inventory (`publicHost`).

The first visible route with another mode than `identity` supplies the title, the icon and the address of the entry in Authentik.

### 13.2 Accounts through SCIM

```yaml
identity:
  provisioning: scim
  scimRoute: web
  scimPath: /scim/v2
  environment:
    scimToken: SCIM_TOKEN
```

`provisioning: scim` stands alone or beside `sso: oidc`. Each mode takes its own fields (`sign-in-field`): a field of a mode that the block does not use is refused. `scimRoute` must name a route of the service (`sign-in-scim-route`), and `scimPath` is a path without escapes, empty segments and slash at its end (`route-path`). V2 derives:

- the SCIM provider `scim.<service>` as a backchannel provider of the application `sso-<service>`. Authentik provisions the users who pass the bindings of that application, which are `application.<service>.access` and `nas_admin`. The mapping `NAS SCIM without groups` skips every group, so the application learns no group of the NAS;
- the token, HMAC-SHA-256 of `application-sign-in-key` over `scim-token`, a zero byte and the name of the provider, which differs from the client secret of the same provider. The importer of Authentik gets it as `NAS_SCIM_<SERVICE>`, the application as the variable that `environment.scimToken` names;
- the address `http://127.0.0.1:1017/<service>`. Caddy answers there on the loopback address only, strips the identity headers and sends `/<service>/<rest>` to `<scimPath>/<rest>` at the target of the route, whatever the authentication of that route is. The nftables table `nas-loopback-guard` admits only `root`, Caddy and the user of Authentik to port 1017 (`appmodel.ScimDoor`).

A SCIM provider that the document no longer asks for is removed with the next import. Authentik removes the accounts of people who left the bindings at its next full comparison (every four hours), and deactivates those of disabled accounts at once.

### 13.3 Sign-in through LDAP

```yaml
identity:
  sso: ldap
  environment:
    ldapUrl: LDAP_URL
    ldapBaseDn: LDAP_BASE_DN
```

`sso: ldap` stands alone or beside `provisioning: scim`. It requires the network of the NAS or an isolated container network without a VLAN (`sign-in-network`). V2 derives:

- the LDAP provider `ldap.<service>` with unique base DN `dc=<service>,dc=nas` (`routerule.LDAPBaseDN`), `bind_mode: direct`, `search_mode: direct`, and `mfa_support: true`, attached to `sso-<service>` (bound only to `application.<service>.access` and `nas_admin`);
- the shared Authentik LDAP outpost `nas-ldap` (`authentik_outposts.outpost`, `type: ldap`) and its API token `nas-outpost-ldap`, derived by HMAC-SHA-256 of `application-sign-in-key` over `outpost-token`, a zero byte and `nas-ldap`, written to `/run/nas-secret-runtime/live/sign-in/outpost-ldap.env`;
- the outpost URL `ldap://127.0.0.1:1018` for host services and `ldap://192.0.2.1:1018` for isolated containers (`appmodel.LDAPDoor`, `firewallrule.LDAPDoor`, GOBRA-FW-09). `nas-authentik-ldap-outpost.service` binds only `127.0.0.1:1018`, and `nas-authentik-ldap-signin.socket` forwards `192.0.2.1:1018` to it over the internal sign-in bridge. LDAP never listens on the LAN. When no enabled application uses `sso: ldap`, the outpost unit stops and the blueprint retires the token and outpost.

### 13.4 Sign-in through HTTP Basic (`proxy-basic`)

```yaml
identity:
  sso: proxy-basic
  basicRoute: web
```

`sso: proxy-basic` stands alone or beside `provisioning: scim`. `basicRoute` must name a route of the service with `exposure.type: hostname`, exactly one hostname, `auth.mode: upstream`, and no static `Authorization` header (`sign-in-basic-route`). Because `proxy-basic` delivers no environment file of its own, it requires no Compose `target` and works for virtual machines as well unless combined with `provisioning: scim`. V2 derives:

- the proxy provider `proxy.<service>` (`mode: forward_single`, `external_host: https://<host>`, `basic_auth_enabled: true`, `intercept_header_auth: false`, `basic_auth_user_attribute: nas.basic.<service>.username`, `basic_auth_password_attribute: nas.basic.<service>.password`, and all five Authentik OAuth2/proxy scope mappings), attached to `sso-<service>` (bound only to `application.<service>.access` and `nas_admin`);
- the shared Authentik proxy outpost `nas-proxy-basic` (`authentik_outposts.outpost`, `type: proxy`) and its API token `nas-outpost-proxy-basic`, derived by HMAC-SHA-256 of `application-sign-in-key` over `outpost-token`, a zero byte and `nas-proxy-basic`, written to `/run/nas-secret-runtime/live/sign-in/outpost-proxy-basic.env`. `nas-authentik-proxy-basic-outpost.service` binds only `127.0.0.1:1019` (`appmodel.ProxyBasicDoor`), and `nas-loopback-guard` admits only `root` and `caddy`;
- Caddy `/outpost.goauthentik.io/*` handling on the hostname site and `forward_auth` to `127.0.0.1:1019` with `Authorization` copied only after stripping client `Authorization` and identity headers, enforcing `X-Authentik-Username`, `X-Authentik-Groups` (`application.<service>.access` or `nas_admin`), and `Authorization` matching `^Basic[[:space:]]+[A-Za-z0-9+/]+=*$` (`routerule.DenyWithoutBasicAuth`), stripping `X-Authentik-*` / `Remote-*` and `authentik_*` cookies, and bounding streams to `8h`. When no enabled application uses `sso: proxy-basic`, the outpost unit stops and the blueprint retires the token and outpost.

## 14. Editor

Cockpit edits one application at a time. `nas-cockpit-api services-review` compiles the draft without saving it. If the draft adds access that the saved state does not have, Cockpit lists it and asks before it writes the file with the expected revision and applies it. The backend validates again. An error names the field, and a refused change keeps the draft.

The list comes from `appspec.Review`, and `nas-v2 validate` and `nas-v2 plan` print it as `review`: public routes, routes without the sign-in of the NAS, listeners open to the local network, public, local and single destinations, ports of the NAS, host networking, connections to other applications, host users, a sandbox that the source decides, capability classes, GPUs, system units and virtual machines. It is information, not a permission: whoever may edit the desired state is root-equivalent, and a refusal is the task of validation. Restricted editors do not exist yet (#139). Cockpit does not ask about the internet access of a new application, which is the default.
