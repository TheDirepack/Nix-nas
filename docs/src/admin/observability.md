# Observability and alerts

The observability path is:

```text
Telegraf -> VictoriaMetrics -> vmalert -> Alertmanager -> optional alertmanager-ntfy -> ntfy
                         \-> optional Grafana
```

## Metrics collection and storage

Telegraf collects host CPU, memory, filesystems, disk I/O, processes, kernel, systemd units, ZFS, SMART, and optional NUT UPS metrics. It writes directly to the loopback VictoriaMetrics endpoint.

Single-node VictoriaMetrics stores the time-series data and provides the PromQL and MetricsQL query endpoint. Configure retention and ports with `nas.observability.*`.

VictoriaMetrics, vmalert and Alertmanager have no login. A firewall rule on the NAS itself admits only the services that need them and root, so `curl` to their local ports works only with `sudo`. Grafana has no local port; it listens on `/run/grafana/grafana.sock`.

Telegraf normally runs unprivileged. SMART collection is the deliberate exception. The `telegraf` account may run only the immutable Nix-store `smartctl` path through the exact sudo rule installed by the module.

## Dashboards

Grafana is optional and runs while the NAS is unlocked. Its declarative VictoriaMetrics datasource points directly to the local VictoriaMetrics service. Nix generates the baseline dashboards. Dashboards created in the Grafana UI remain in Grafana's mutable state.

## Alerts

`vmalert` evaluates NAS rules against VictoriaMetrics and sends firing and resolved alerts to Alertmanager. Alertmanager also receives native events from failed units, Hangar jobs, Buddy Backup, SMART and ZFS. It owns grouping, deduplication, inhibition, repeat timing and silences.

Alertmanager groups by the complete label set and waits 30 seconds to collect related firings. Updates to a group can go out once a minute. Metric alerts repeat every four hours until resolved. Native events expire after a day and produce a single firing notification. Critical filesystem alerts suppress warnings for the same host and path. When SMART alerting uses metrics, a failed SMART status suppresses temperature warnings for the same host and disk.

The metric rule for failed units skips units that report their own failures. A daily check warns when the managed pool is 80% full. The filesystem rules warn about the other mounts, and report critically low space on all of them, the managed storage root included. When smartd is enabled, it reports SMART failures and self-test results, and its own failure is an alert.

When ntfy is enabled, Alertmanager sends its webhook notifications to `alertmanager-ntfy`. The bridge authenticates to the loopback ntfy service with runtime-only credentials rendered from the activated NAS secrets.

`ntfy-sh.service` waits for its loopback health endpoint before completing startup,
so health-failure notifications ordered after it do not race the HTTP listener.
The readiness check is bounded to 15 seconds; failure remains visible in systemd.
It does not clear failed units or retry notification publication.

Enable `nas.observability.diagnosticsWeb.enable` to add the Alertmanager UI at `/alerts/` and VictoriaMetrics VMUI at `/victoriametrics/` to the administrator's Authentik launcher. Both backends also keep their loopback endpoints. Grafana dashboards are at `/metrics/` when Grafana is enabled.

Notifications use `https://<nas-hostname>.local:2443/`. The `/notifications/` page redirects there. Set `nas.observability.ntfy.publicPort` to change the port. Use this origin as the server in the ntfy app.

The iPhone app shows messages late unless `nas.observability.ntfy.upstreamBaseUrl` names a public ntfy server, such as `https://ntfy.sh`, that wakes it. That server receives a hash of the topic and the message ID.

Native events go through `/var/lib/nas-alert`:

- While `alertmanager.service` or `alertmanager-ntfy.service` does not run, `nas-alert` sends new events directly to ntfy. It always does so for failures of these two units and of `nas-alertmanager-ntfy-config.service`.
- While the NAS is locked, events wait there for delivery after unlock.
- Alertmanager keeps alerts only in memory. Each submitted event therefore stays on disk until it expires, and Alertmanager gets it again after a restart. After a power loss it can repeat a notification of the last minutes.
- A submission without an answer is repeated with the same alert identity, so a delayed response does not trigger a second delivery path.
- An event that a receiver refuses as invalid (HTTP 400, 413 or 422) is dropped, with a line in the journal, so that it does not hold up the others.

### Get alerts on your phone

Alerts are on with the `observability` profile, which the installer selects. They reach a phone after you subscribe to them once. The NAS must be unlocked, and the phone must reach it: at home, or through a [VPN](remote-access.md).

1. Install the ntfy app and trust the [CA certificate of the NAS](installation.md#step-3-complete-guided-setup) on the phone.
2. Read the topic and the password on the NAS:

   ```console
   sudo cat /run/nas-secrets/observability/ntfy-topic
   sudo cat /run/nas-secrets/observability/ntfy-admin-password
   ```

3. In the app add the user `admin` with this password for the server `https://<nas-hostname>.local:2443`, then subscribe to the topic on that server.
4. Send a test: **Send a test alert** on the **Operations** page of Cockpit, or `sudo systemctl start nas-alert-test.service`. It takes the way that alerts take at that moment and fails if ntfy does not accept the message. Alertmanager itself is not part of the test.

`nas-doctor` and the overview warn while alerts are off (`nas.alerting.enable = false`).

### Get a message when the NAS is off or locked

A NAS that is off, locked or without internet cannot send alerts. A service outside the NAS can notice this, for example [Healthchecks](https://healthchecks.io/), which you can also host elsewhere yourself. Create a check there with a period of 5 minutes and a grace time of 30 minutes, and give its address to the NAS:

```nix
nas.alerting.heartbeatUrl = "https://hc-ping.com/<uuid>";
```

The NAS requests this address every five minutes while it is unlocked. The request carries nothing about the NAS, but the service sees your public IP address. An update that restarts the NAS leaves it locked, so the message also reminds you to unlock it.

## What to check when telemetry looks wrong

1. Open **NAS Overview** and check failed services.
2. Inspect `telegraf.service`, `victoriametrics.service`, `vmalert-nas.service`, and `alertmanager.service` when alerting is enabled.
3. Use VictoriaMetrics VMUI or the loopback query endpoint to confirm recent `system_uptime` samples exist.
4. Check `/alerts/` when the diagnostics pages are enabled, or query Alertmanager on loopback as root.
5. If only push notifications are missing, inspect `alertmanager-ntfy.service` and `ntfy-sh.service` separately from metric ingestion and rule evaluation.

The external observability drill writes a synthetic metric, queries it back, checks vmalert and Alertmanager, and verifies ntfy delivery when notifications are enabled.
