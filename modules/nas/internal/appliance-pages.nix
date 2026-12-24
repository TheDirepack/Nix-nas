# Pages of the appliance itself behind Caddy, for administrators only.
{ cfg, lib, adminPage, ntfyOrigin }:

let
  obs = cfg.observability;
  loopback = port: "127.0.0.1:${toString port}";
in
[
  {
    name = "cockpit";
    title = "NAS Cockpit";
    handler = adminPage {
      name = "cockpit";
      upstream = "unix//run/nas-cockpit-sso/gate.sock";
      proxy = ''
        header_up X-Forwarded-Proto https
        header_up X-Forwarded-Prefix /cockpit
      '';
    };
  }
]
++ lib.optional (obs.enable && obs.grafana.enable) {
  name = "metrics";
  title = "Grafana";
  handler = adminPage {
    name = "metrics";
    upstream = "unix//run/grafana/grafana.sock";
    proxy = ''
      header_up X-WEBAUTH-USER {http.request.header.Remote-User}
      header_up X-WEBAUTH-NAME {http.request.header.Remote-Name}
      header_up X-WEBAUTH-EMAIL {http.request.header.Remote-Email}
      header_up X-WEBAUTH-ROLE Admin
      header_up X-Forwarded-Proto https
      header_up X-Forwarded-Prefix /metrics
      header_down X-Frame-Options SAMEORIGIN
    '';
  };
}
++ lib.optional obs.enable {
  name = "victoriametrics";
  title = "VictoriaMetrics";
  handler = adminPage {
    name = "victoriametrics";
    upstream = loopback obs.victoriaMetricsPort;
    # These endpoints accept GET, so a link on another web page could delete the
    # metrics of a signed-in administrator.
    directives = ''
      @victoriametrics_admin path */admin/* */internal/* */snapshot* */graphite/tags/*
      respond @victoriametrics_admin 403
    '';
  };
}
++ lib.optional (obs.enable && cfg.alerting.enable) {
  name = "alerts";
  title = "Alerts";
  handler = adminPage {
    name = "alerts";
    upstream = loopback obs.alertmanagerPort;
    directives = "uri strip_prefix /alerts";
  };
}
++ lib.optional obs.ntfy.enable {
  name = "notifications";
  title = "Notifications";
  handler = ''
    @page_notifications path /notifications /notifications/*
    handle @page_notifications {
      redir * ${ntfyOrigin}/
    }
  '';
}
