# CopyParty configuration

CopyParty is the authoritative share-management system. Authentik supplies trusted usernames/groups but does not generate volumes, paths, ACLs, flags, quotas, or share links.

## Mutable configuration

The single authoritative include directory is:

```text
/var/lib/copyparty/user.d/
```

The seed file `00-local-overrides.conf` is created only when absent and remains mutable. It is exposed to `nas_admin` at `/shares/admin/copyparty-config`.

Reload native configuration with CopyParty's control panel or:

```console
systemctl reload copyparty
```

Some global settings require a service restart.

## Seeded volumes

CopyParty serves its volumes below `/shares`. In its configuration, the volume `[/users]` is the one at the address `https://<nas-hostname>.local/shares/users`.

- `/`: read access to the share tree for `application.copyparty.files`; administrators retain full access.
- `/users`: administrators only. This volume keeps personal folders private while CopyParty does not know their owner yet, or after the owner lost file access. Keep it.
- `/users/${u%+application.copyparty.files}`: dynamic per-user volume.
- `/admin`: administrators only. Without this volume every reader of `/` could read it, also through WebDAV.
- `/admin/copyparty-config`: administrator-only configuration volume.
- `/tftp`: optional anonymous read-only TFTP volume; an administrator may explicitly enable unauthenticated writes on a tightly trusted provisioning LAN.

The names `/s` (share links) and `/dav` (WebDAV) belong to the appliance. A folder with one of these names at the top of the share tree cannot be opened, whatever its capitalization, and CopyParty does not start with a volume `[/s]`.

Add shared/group volumes directly in CopyParty configuration. Reference Authentik groups with normal CopyParty group ACL syntax.

CopyParty serves uploaded HTML as plain text on the appliance's shared management origin. This service-wide setting also applies to existing volumes and native share links. Keep it enabled when CopyParty shares an origin with Cockpit and Authentik.

## Previous versions

Users find older versions of their files at `/versions/`, taken from the ZFS (`.zfs/snapshot`) or Btrfs (`.snapshots`) snapshots of the share tree. The page needs `application.copyparty.files` and is read-only. Before it shows a folder of a snapshot, it asks CopyParty whether this user may read the folder at the same address now:

- A user who lost access to a folder also lost its old versions. A user who got access to a folder sees its old versions, including files deleted before that. Delete the snapshots if they must not.
- Files that exist but that CopyParty does not list for the user, such as names with a leading dot, stay hidden.
- The page knows only the places in the share tree. The address of a volume must match its folder, as `[/photos]` does with `<share root>/photos`. A volume with its data elsewhere has no old versions there. Do not give a volume the address of another folder of the share tree: its readers could see the old files of that folder.
- Snapshots that belong to a running backup are not shown.

The unit is `nas-old-versions.service`.

## Native shares

Share links have the address `/shares/s/<key>/`. They work without a sign-in, until they expire or are deleted, and open only the files that were shared. A share can have a password. Users can share what the ACLs and share-related flags of a volume allow, and see and delete their own links at `/shares/?shares`.

CopyParty shows nobody the links of other users, administrators included. On the NAS, root can act for the owner:

```bash
copyparty_as() { sudo curl -s --unix-socket /run/copyparty/http.sock -H "Remote-User: $1" -H 'Remote-Groups: application.copyparty.files' "${@:2}"; }
copyparty_as alice 'http://localhost/shares/?shares' | grep -o '/shares/s/[A-Za-z0-9_-]*' | sort -u
copyparty_as alice -X POST 'http://localhost/shares/?eshare=rm&skey=KEY'
```

`KEY` is the last part of a listed address.
