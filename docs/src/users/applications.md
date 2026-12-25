# Applications

A new ordinary user starts with no NAS application access. An administrator assigns only the required `application.<service>.<capability>` groups in Authentik. Membership in `nas_users` is not a grant; `nas_admin` is the trusted administrator bypass.

| Application | Required V2 capability group | What the user can do |
|---|---|---|
| CopyParty | `application.copyparty.files` | Browse personal/shared volumes, upload and download files, and use native share links where CopyParty ACLs allow it. |
| WebDAV | `application.copyparty.webdav` + `application.copyparty.files` | Connect a WebDAV client to the CopyParty WebDAV endpoint. The endpoint alone exposes no volume: the share tree and the personal volume are seeded for `application.copyparty.files`, so grant both groups for file access. |
| Syncthing | `application.syncthing.access` | Declare personal devices in Authentik; the NAS reconciles the user's managed sync objects. |
| Vaultwarden | `application.vaultwarden.access` | Use the personal Vaultwarden service through Authentik. In a Bitwarden app, enter `https://<nas-hostname>/vault` as the server and sign in with single sign-on. |

## Get an older version of a file back

Open **Previous versions** in the portal, or `https://<nas-hostname>/versions/`. It shows the snapshots that the NAS keeps of your files:

- Choose a time to see a folder as it was then, with the files and folders that were deleted since.
- Choose a file to see its versions.
- **Download** saves a file or, as a ZIP file, a whole folder. Upload it in CopyParty if you want it back in its place.

The page changes nothing on the NAS. It shows only what you may read in CopyParty now. How far back it goes depends on the snapshots of the administrator; a change between two snapshots is in neither. The page does not replace a backup.

Use [User settings](settings.md) for password, MFA, profile, and personal Syncthing-device changes.

A link appearing in a portal is not an authorization grant. Caddy and the destination service enforce access independently, and CopyParty remains authoritative for file ACLs, quotas, and share behavior.
