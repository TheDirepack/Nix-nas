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
