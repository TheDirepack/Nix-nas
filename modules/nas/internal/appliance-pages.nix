# Pages of the appliance itself behind Caddy, for administrators only. One with a
# title is an entry in the launcher of Authentik.
{ cfg, lib, adminPage, refuseClosed, ntfyOrigin }:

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
      cockpitJwt = true;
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
++ [
{
  name = "victoriametrics";
  title = "VictoriaMetrics";
  enabled = obs.enable && obs.diagnosticsWeb.enable;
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
{
  name = "alerts";
  title = "Alerts";
  enabled = obs.enable && cfg.alerting.enable && obs.diagnosticsWeb.enable;
  handler = adminPage {
    name = "alerts";
    upstream = loopback obs.alertmanagerPort;
    directives = "uri strip_prefix /alerts";
  };
}
]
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
# Agents bring a token instead of the session of a browser, so this route has no
# forward-auth. nas-mcp checks the token of each request.
++ lib.optional cfg.mcp.enable {
  name = "mcp";
  handler = ''
    @page_mcp path /mcp/* /.well-known/oauth-protected-resource/mcp/*
    handle @page_mcp {
      route {
        ${refuseClosed "mcp"}
        reverse_proxy unix//run/nas-mcp.sock
      }
    }
  '';
}
