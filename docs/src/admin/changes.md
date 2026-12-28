# Who changed what

The page **Changes** of the NAS in Cockpit lists the changes of the NAS, the newest first: who made a change, what it was, when, and how it ended. The search field finds a person, an application or an action. `sudo nas-cockpit-api audit` prints the same list as JSON.

## What the list holds

| Source | Examples | Name in the list |
|---|---|---|
| The page of the NAS in Cockpit | mode, edit, update or removal of an application; update of the system; disks; a started job; a download of the password database | the Authentik user |
| An [agent](agents.md) | each change, and each call that was refused or had to wait | the Authentik user for whom it works, and the agent |
| The unlock page | each attempt to unlock | the Authentik user |
| A command in the terminal of Cockpit | `nas-secrets`, `zfs rollback`, `nas-update --apply` | every administrator who has Cockpit open at that moment |
| A command over SSH or at the console | the same | the account of the NAS, also after `sudo` |
| The NAS itself | an automatic update, the setup, a state restore, each saved version of the applications | the unit |
| Authentik | new, changed and deleted users, groups and settings; new passwords; secrets that somebody looked at | the Authentik user |

A saved version of the applications is a commit in the Git repository `<storageRoot>/nas-control/config-history.git`. The list shows its number, so you can look up what the version changed.

Not in the list are:

- routine work, such as a synchronization of the accounts. The journal has it.
- single sign-ins. They are in Authentik under **Events > Logs**.
- commands that change files or units directly. Whoever has a root terminal can change everything without a command of the NAS.
- changes in other pages of Cockpit, such as **Services**, **Networking** or **Hangar**.

An entry **Not finished** belongs to a change that runs now, or whose program was killed.

## How long it is kept

The NAS keeps its part in `/var/lib/nas-audit`, with one file for each month, and deletes a month after `nas.auditLog.keepDays` days (730). The log is on the system disk, so it also records the attempts to unlock.

Each state bundle, and so each backup of the NAS, contains the log. A state restore adds the entries of the bundle to those of the NAS and removes none.

Authentik keeps its events for one year; you can change that in Authentik under **System > Settings**. They are in the backup with its database, and are missing from the page while the NAS is locked.

## What it does not prove

The NAS only adds to the log, but an administrator is `root` and can also change the file. To have a record that no administrator of the NAS can change, keep backups in a place that they cannot delete from.
