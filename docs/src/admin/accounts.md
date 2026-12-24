# Accounts and access

Authentik is the authority for human accounts, passwords, MFA, and group membership. Use the Authentik UI for ordinary administration. The `nas-setup account` commands provide a guarded CLI for NAS-managed account changes and automatically reconcile related reserved groups and Syncthing state.

## Create or update an account

Send a new password over standard input so it never appears in the process list:

```bash
printf '%s\n' 'new password' | \
  nas-setup account apply \
    --username alice \
    --name 'Alice Example' \
    --email alice@nas.local \
    --group nas_users \
    --password-stdin
```

When an account already exists, omitted name, email, enabled state, groups, and attributes are preserved. Supplying one or more `--group` options replaces the account's complete **reserved NAS identity-role** group set; unrelated custom Authentik groups are preserved. The CLI rejects application capability groups (and the retired `nas_allow_*` groups). Grant application access separately in Authentik after creating the account.

Use `--enabled` or `--disabled` only when you intend to change the account state.

A command that is refused changes nothing. One that stops halfway names the accounts it already changed; correct the cause and repeat it. If setting a password failed, set it again, because Authentik never shows which one is in effect.

## Grant administrator access

Administrator membership is intentionally explicit:

```bash
nas-setup account apply \
  --username operator \
  --email operator@nas.local \
  --administrator \
  --enabled \
  --set-password
```

`nas_admin` must always retain at least one enabled explicit member. Plans that would remove the final administrator are rejected before the first write. Replacing the sole administrator in one plan is supported: the new administrator is added before the old one is demoted.

## Disable an account

```bash
nas-setup account disable alice
```

Disabling an account:

- removes reserved NAS administrator and identity-role groups;
- marks the Authentik account inactive;
- adds `nas_disabled`;
- stops the synchronization of the devices of the account;
- preserves unrelated custom Authentik groups; and
- preserves the user's ZFS data.

It does not end the public share links that the user created in CopyParty: they work without a sign-in. Open `/shares/?shares` as an administrator and delete them.

With Vaultwarden, also disable the user in `/vault/admin`: the Bitwarden apps sign in to Vaultwarden itself and not to Authentik. When you delete the account, delete the user there too.

The earlier roles are gone, so name them when you enable the account again:

```bash
nas-setup account apply --username alice --enabled --group nas_users
```

## Delete or rename an account

Files belong to the user name, not to the account: whoever gets the name `alice` later also gets the folder `/tank/shares/users/alice`. So:

1. Disable the account and delete its share links, as above.
2. Move the folder of the user away, or delete it, with `sudo mv` or `sudo rm -r`.
3. Delete the account in Authentik under **Directory > Users**.

To rename a user, change the user name in Authentik and rename the folder to the new name before that user opens `/shares` again. Syncthing makes new folders for the new name, and the user must accept them on each device.

## Application capabilities

`nas_users` is a baseline identity group, not an application-access grant. Managed Services V2 compiles one Authentik capability group per declared service capability, such as `application.copyparty.files`. [Account and permission model](../permissions.md) lists the groups of the shipped applications and what they open.

Assign those groups in Authentik, not through `nas-setup account apply`. The retired `nas_allow_*` and `nas_deny_*` groups are not V2 authorization rules.

Disabling a service retains its declared capability groups and memberships.
Removing the service or a capability declaration deletes the corresponding
group. A V2 rollback can recreate that group, but it cannot recover its former
memberships; preserve the relevant Authentik backup and review assignments before
removing declarations, then regrant access in Authentik if needed.

## Password handling

Prefer Authentik's UI for normal password changes and MFA recovery. When using NAS CLI commands, use `--password-stdin` or the interactive `--set-password` path rather than putting a password in a command argument or persistent configuration file.

## Revoke an existing console session

Cockpit access grants root-equivalent appliance administration through a
shared host session. Only members of `nas_admin` have
access; add only trusted NAS administrators to it.

A session ends within one minute after its administrator signs out of Authentik,
is removed from `nas_admin`, or is disabled. While Authentik is down, this can
take eleven minutes. Signing out in one browser also ends the Cockpit sessions of
the same administrator in other browsers. Commands in a terminal of the page end
with the session. Jobs that run on their own, such as a backup or an update,
continue. There is no idle limit, so sign out when you leave a shared computer.

Other pages of the NAS keep the groups from the time of the sign-in for up to one
hour. After you remove someone from a group, also end their sessions in Authentik
under **Directory > Users**, on the **Sessions** tab of the user.

To disconnect everyone at once, run this from a trusted local console or an
authorized SSH session:

```bash
sudo systemctl restart nas-cockpit-sso.service
```

Then review any work already launched: closing a connection does not undo changes.

Applications served under paths on the same hostname as Cockpit and Authentik
share their browser origin. Treat those applications as trusted browser code;
path-specific access groups do not isolate their scripts. Use separate V2
hostname exposures for applications that need a different browser trust boundary;
those applications sign their users in themselves.
