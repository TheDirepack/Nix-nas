# Remote access with Tailscale or NetBird

A VPN lets your own devices reach the NAS from anywhere. No port is open at your
router, and nobody outside the VPN sees the NAS. The NAS supports
[Tailscale](https://tailscale.com/) (also with your own
[Headscale](https://headscale.net/) server) and [NetBird](https://netbird.io/).
Choose one built-in client. To switch, disable the old client in the same
configuration that enables the new one.

## Connect the NAS

1. Create a key for the NAS in the administration of the VPN: an *auth key* in
   Tailscale or Headscale, a *setup key* in NetBird.
2. Turn the client on in the configuration of the NAS. Leave `controlServer` out if
   you use the service of Tailscale or NetBird:

   ```nix
   nas.remoteAccess.netbird = {
     enable = true;
     controlServer = "https://netbird.example.net";
   };
   ```

   For Tailscale the same options are under `nas.remoteAccess.tailscale`.
3. Apply the configuration, store the key and unlock again:

   ```bash
   sudo nas-secrets set-netbird-setup-key      # or set-tailscale-auth-key
   sudo nas-secrets activate
   ```

4. Check that the NAS is in the list of devices of the VPN. On the NAS,
   `sudo netbird status` or `tailscale status` shows the connection.

Your own control server belongs on another machine, for example a small server on
the internet. On the NAS it would not be reachable from outside, and it would stop
whenever the NAS is locked.

## Choose what is open

**Nothing is open on the VPN at first.** The networks are called `tailscale` and
`netbird`. Name them for each application that you want to use from outside:

```yaml
routes:
  web:
    networks: [lan, netbird]
```

[Networks beside the LAN](networking.md#networks-beside-the-lan) explains this
setting. To administer the NAS over the VPN, open these parts as well:

```nix
nas.networking.overlays.netbird.management = [ "ssh" "console" ];
```

Two places decide about each connection, and both have to allow it. The control
server decides which devices reach the NAS. Use its groups and policies to keep a
device out. The NAS decides what those devices find there.

## Use the normal address

Applications, sign-in and certificate work only under the name of the NAS
(`nas.identity.publicHost`). Names that end in `.local` do not work through a VPN.
Use a name in a domain of your own instead, for example `nas.example.net`, and let it
lead to two addresses:

- **at home:** the address of the NAS in your network, in the DNS of your router;
- **in the VPN:** the VPN address of the NAS, in the DNS settings of the control
  server.

Remote devices must also trust the certificate of the NAS, like your devices at home.

## Administer the NAS only over the VPN

You can close SSH, Cockpit and the monitoring pages on the LAN, so that only the VPN
and the console of the NAS have them. Applications and the sign-in stay open at home.
The VPN needs `"ssh"` in its `management` for this, and `"console"` if you want to use
Cockpit at all.

1. Close the administration on the LAN:

   ```bash
   sudo nas-lan-management close
   ```

   This lasts ten minutes. Connections that already exist stay open.
2. Connect with SSH over the VPN, **with a new connection**, and keep the closure:

   ```bash
   sudo nas-lan-management keep
   ```

   The command refuses every other session, so you cannot lock yourself out by
   mistake. Without it the LAN opens again after ten minutes, or when the NAS
   restarts.

`nas-lan-management status` shows the current state, and `sudo nas-lan-management
open` opens the administration at home again.

If the VPN fails later, run `open` at the console of the NAS (screen and keyboard, or
a remote console of the hardware). While the NAS is locked there is no VPN, so then
only the console and the unlock page work. If a new configuration has no VPN with
`"ssh"`, the administration opens on the LAN by itself.

## While the NAS is locked

There is no VPN while the NAS is locked. The keys and the identity of the NAS in the
VPN are behind the KeePassXC password, so nobody can pose as your NAS with a stolen
system disk. **You therefore cannot unlock the NAS over the VPN.** After a power cut
somebody at home has to open the [unlock page](../locked-unlock.md), or you need
another way into your home network, such as a VPN on the router.

## Remove the NAS from a VPN

1. Delete the NAS and its key in the administration of the control server. The other
   devices lose the connection at once. If you delete only the device, a key that can
   be used again registers the NAS at the next unlock.
2. Set `enable = false` and apply the configuration.
3. Delete `<storageRoot>/remote-access/tailscale` or `<storageRoot>/remote-access/netbird`,
   and the entry of the key in KeePassXC.

To move the NAS to another control server, do step 1, stop the service (`tailscaled`
or `netbird`), delete the folder of step 3, change `controlServer`, store the new key
and unlock again.

## Limits

- The NAS uses neither the DNS settings nor the routes of the VPN, and it does not
  forward traffic to other devices at home.
- The SSH servers inside Tailscale and NetBird stay off. Use the normal SSH access
  with your key.
- The clients open no port at your router. If no direct connection is possible, the
  traffic goes through a relay of the VPN. It stays encrypted but is slower.
