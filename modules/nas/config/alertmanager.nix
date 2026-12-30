{ config, lib, pkgs, nasInternal, ... }:

let
  cfg = config.nas;
  obs = cfg.observability;
  inherit (nasInternal) failureAlert observabilitySecretDir;
  # ntfy has a template for Alertmanager, but that shows fields that our alerts
  # lack. Each message holds one alert, because the route groups by all labels.
  template = pkgs.writeTextDir "nas.yml" ''
    title: |
      {{ if eq .status "resolved" }}Resolved: {{ end }}{{ (index .alerts 0).annotations.summary }}
    message: |
      {{ with (index .alerts 0).annotations.description }}{{ . }}{{ end }}
    priority: |
      {{ if eq .status "resolved" }}2{{ else if eq (printf "%v" (index .alerts 0).labels.severity) "critical" }}5{{ else }}4{{ end }}
  '';
in
{
  config = lib.mkIf (obs.enable && cfg.alerting.enable) {
    services.ntfy-sh.settings = lib.mkIf obs.ntfy.enable { template-dir = "${template}"; };

    systemd.services.alertmanager = {
      onFailure = failureAlert;
      wantedBy = lib.mkOverride 90 [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      wants = lib.optional obs.ntfy.enable "ntfy-sh.service";
      after = lib.optional obs.ntfy.enable "ntfy-sh.service";
      serviceConfig = lib.mkIf obs.ntfy.enable {
        LoadCredential = [
          "ntfy-topic:${observabilitySecretDir}/ntfy-topic"
          "ntfy-password:${observabilitySecretDir}/ntfy-admin-password"
        ];
        # The topic is a secret too, and part of the address.
        ExecStartPre = lib.mkAfter [
          (pkgs.writeShellScript "alertmanager-ntfy-url" ''
            set -euo pipefail
            umask 077
            printf 'http://127.0.0.1:%s/%s?template=nas' ${toString obs.ntfy.port} \
              "$(<"$CREDENTIALS_DIRECTORY/ntfy-topic")" >/tmp/ntfy-url
          '')
        ];
      };
    };
  };
}
