# Observability and alerts

Once a minute, while the NAS is unlocked, `nas-alert` measures the NAS. It reads the processor, the memory, the file systems, the failed units and the UPS, and asks the disks every five minutes. A disk that sleeps stays asleep. `/var/lib/nas-alert/history` keeps the measurements of 31 days, about 6 MB. No other service runs for this.

## Charts

The page **Monitoring** of Cockpit shows how busy the processor was, the memory and space in use, and the temperature of the disks, over 6 hours, 24 hours, 7 days or 30 days. Move over a chart, or use its arrow keys, to read the values of one time in the table below it. With a UPS the page also shows its state, and a chart of its battery and its load. ZFS gives its cache back when a program needs memory, so the cache does not count as in use.

For more, install a monitoring application of your choice under [Applications](applications.md).

## Alerts

Every minute `nas-alert` looks for problems: failed units, full file systems, hot disks, a UPS that runs on battery or does not answer, and backup schedules that do not run. A problem must last for some minutes before it sends an alert. The alert repeats every four hours until the problem ends, and then a quiet message says so. Failed units, Hangar jobs, Buddy Backup, SMART and ZFS also report their failures at once, one message each. Critical alerts are urgent on the phone.

The page **Monitoring** of Cockpit lists the open alerts.

The metric rule for failed units skips units that report their own failures. A daily check warns when the managed pool is 80% full. The filesystem rules warn about the other mounts, and report critically low space on all of them, the managed storage root included. When smartd is enabled, it reports SMART failures and self-test results, and its own failure is an alert.

`ntfy-sh.service` waits for its loopback health endpoint before completing startup,
so health-failure notifications ordered after it do not race the HTTP listener.
The readiness check is bounded to 15 seconds; failure remains visible in systemd.
It does not clear failed units or retry notification publication.

Notifications use `https://<nas-hostname>.local:2443/`. The `/notifications/` page redirects there. Set `nas.observability.ntfy.publicPort` to change the port. Use this origin as the server in the ntfy app.

The iPhone app shows messages late unless `nas.observability.ntfy.upstreamBaseUrl` names a public ntfy server, such as `https://ntfy.sh`, that wakes it. That server receives a hash of the topic and the message ID.

An alert is a file in `/var/lib/nas-alert` until ntfy has accepted it. It waits there while the NAS is locked or ntfy does not run. One that ntfy refuses as invalid is dropped, with a line in the journal, so that it does not hold up the others.

### Get alerts on your phone

Alerts are on with the `observability` profile, which the installer selects. They reach a phone after you subscribe to them once. The NAS must be unlocked, and the phone must reach it: at home, or through a [VPN](remote-access.md).

1. Install the ntfy app and trust the [CA certificate of the NAS](installation.md#step-3-complete-guided-setup) on the phone.
2. Read the topic and the password on the NAS:

   ```console
   sudo cat /run/nas-secrets/observability/ntfy-topic
   sudo cat /run/nas-secrets/observability/ntfy-admin-password
   ```

3. In the app add the user `admin` with this password for the server `https://<nas-hostname>.local:2443`, then subscribe to the topic on that server.
4. Send a test: **Send a test alert** on the **Operations** page of Cockpit, or `sudo systemctl start nas-alert-test.service`. It fails if ntfy does not accept the message.

`nas-doctor` and the overview warn while alerts are off (`nas.alerting.enable = false`).

### Get a message when the NAS is off or locked

A NAS that is off, locked or without internet cannot send alerts. A service outside the NAS can notice this, for example [Healthchecks](https://healthchecks.io/), which you can also host elsewhere yourself. Create a check there with a period of 5 minutes and a grace time of 30 minutes, and give its address to the NAS:

```nix
nas.alerting.heartbeatUrl = "https://hc-ping.com/<uuid>";
```

The NAS requests this address every five minutes while it is unlocked and its alerts work: nothing on the NAS can send an alert that alerts fail. `nas-doctor` and the overview of Cockpit show that failure as well. The request carries nothing about the NAS, but the service sees your public IP address. An update that restarts the NAS leaves it locked, so the message also reminds you to unlock it.

## What to check when measurements or alerts are missing

1. Read `sudo journalctl -u nas-alert-watch.service`. It names each measurement that failed.
2. Send a test alert on the **Operations** page. If it fails, check `ntfy-sh.service`.
3. `sudo nas-doctor` shows failed services.
