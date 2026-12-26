# The server through which agents manage the NAS. The settings of the agents
# decide what each of them may do; Cockpit edits them.
{ config, lib, nasInternal, ... }:

let
  cfg = config.nas;
in
{
  config = lib.mkIf cfg.mcp.enable {
    systemd.tmpfiles.rules = [ "d /var/lib/nas-control/agents 0700 root root -" ];

    # A lock removes the socket, so nothing answers while the NAS is locked.
    systemd.sockets.nas-mcp = {
      description = "Caddy-only listener for agents";
      wantedBy = [ "nas-protected-services.target" ];
      partOf = [ "nas-protected-services.target" ];
      socketConfig = {
        ListenStream = "/run/nas-mcp.sock";
        SocketUser = "root";
        SocketGroup = config.services.caddy.group;
        SocketMode = "0660";
        RemoveOnStop = true;
      };
    };
    # It has no file system sandbox: the operations that it starts create and
    # mount datasets, which would be mounted only inside of it.
    systemd.services.nas-mcp = {
      description = "Runs the calls of agents within the limits of their settings";
      partOf = [ "nas-protected-services.target" ];
      requires = [ "nas-mcp.socket" ];
      after = [ "nas-mcp.socket" "authentik.service" ];
      serviceConfig = {
        ExecStart = lib.escapeShellArgs [
          "${nasInternal.nasMcp}/bin/nas-mcp"
          "--host" cfg.identity.publicHost
          "--authentik-url" "http://127.0.0.1:${toString nasInternal.authentikPort}${lib.removeSuffix "/" cfg.identity.authentikPath}"
          "--peer" config.services.caddy.user
        ];
        # The calls that wait for a person. A restart forgets them.
        RuntimeDirectory = "nas-mcp";
        RuntimeDirectoryMode = "0700";
        Restart = "on-failure";
        RestartSec = "2s";
        # A stop waits for the call that runs.
        KillMode = "mixed";
        TimeoutStopSec = "15min";
        UMask = "0027";
        NoNewPrivileges = true;
      };
    };
  };
}
