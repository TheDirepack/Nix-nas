# Observability and alerts

The observability path is:

```text
Telegraf -> VictoriaMetrics -> vmalert -> Alertmanager -> optional alertmanager-ntfy -> ntfy
                         \-> optional Grafana
```

## Metrics collection and storage

Telegraf collects host CPU, memory, filesystems, disk I/O, processes, kernel, systemd units, ZFS, SMART, and optional NUT UPS metrics. It writes directly to the loopback VictoriaMetrics endpoint.

Single-node VictoriaMetrics stores the time-series data and provides the PromQL and MetricsQL query endpoint. Configure retention and ports with `nas.observability.*`. Use `/victoriametrics/` for VMUI and API inspection.

VictoriaMetrics, vmalert and Alertmanager have no login. A firewall rule on the NAS itself admits only the services that need them and root, so `curl` to their local ports works only with `sudo`. Grafana has no local port; it listens on `/run/grafana/grafana.sock`.

Telegraf normally runs unprivileged. SMART collection is the deliberate exception. The `telegraf` account may run only the immutable Nix-store `smartctl` path through the exact sudo rule installed by the module.

## Dashboards

Grafana is optional and runs while the NAS is unlocked. Its declarative VictoriaMetrics datasource points directly to the local VictoriaMetrics service. Nix generates the baseline dashboards. Dashboards created in the Grafana UI remain in Grafana's mutable state.

## Alerts

`vmalert` evaluates NAS rules against VictoriaMetrics and sends firing and resolved alerts to Alertmanager. Alertmanager owns grouping, deduplication, inhibition, repeat timing, and the `/alerts/` status interface.

The current routing policy groups by the complete alert label set, waits 30 seconds before sending a new group so related firings batch together, allows updates to a group once per minute, and repeats unresolved alerts every four hours. Inhibition is limited to documented pairs: `NasSmartHealthFailed` inhibits `NasDiskTemperatureHigh` for the same host and disk, and `NasFilesystemCriticalSpace` inhibits `NasFilesystemLowSpace` for the same host and path. Unrelated critical alerts do not silence unrelated warnings.

When ntfy is enabled, Alertmanager sends its webhook notifications to `alertmanager-ntfy`. The bridge authenticates to the loopback ntfy service with runtime-only credentials rendered from the activated NAS secrets.

`ntfy-sh.service` waits for its loopback health endpoint before completing startup,
so health-failure notifications ordered after it do not race the HTTP listener.
The readiness check is bounded to 15 seconds; failure remains visible in systemd.
It does not clear failed units or retry notification publication.

- **Alerts/status:** `/alerts/`
- **Grafana:** `/metrics/`
- **VictoriaMetrics:** `/victoriametrics/`
- **Notifications:** `https://<nas-hostname>.local:2443/` (`/notifications/` redirects there). ntfy cannot run below a path, so it has its own port, `nas.observability.ntfy.publicPort`. Use this address as the server in the ntfy app.

The iPhone app shows messages late unless `nas.observability.ntfy.upstreamBaseUrl` names a public ntfy server, such as `https://ntfy.sh`, that wakes it. That server gets a hash of the topic and the message ID, not the text.

Some alerts do not come from metrics: failed units, SMART results (a short self-test every night and a long one each month), ZFS events, and critical findings of the daily `nas-doctor` run. They go to ntfy directly. While the NAS is locked they wait in `/var/lib/nas-alert` and are sent after the unlock.

There is no separate NAS alert-router database or custom deduplication state. Alertmanager owns alert-routing state, and ntfy owns notification-server state.

## What to check when telemetry looks wrong

1. Open **NAS Overview** and check failed services.
2. Inspect `telegraf.service`, `victoriametrics.service`, `vmalert-nas.service`, and `alertmanager.service` when alerting is enabled.
3. Use VictoriaMetrics VMUI to confirm recent `system_uptime` samples exist.
4. Check `/alerts/` for Alertmanager state.
5. If only push notifications are missing, inspect `alertmanager-ntfy.service` and `ntfy-sh.service` separately from metric ingestion and rule evaluation.

The external observability drill writes a synthetic metric, queries it back, checks vmalert and Alertmanager, and verifies ntfy delivery when notifications are enabled.
