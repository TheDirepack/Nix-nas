# Caddy routes to the two sockets of nas-setup-api.service. The socket paths
# must match application-services.nix.
let
  # Neither route takes a body. Caddy has no smaller limit than one byte:
  # zero means none. The file matcher opens what it looks for and cannot open a
  # socket, so it asks for the runtime directory, which stops with the service.
  capabilityProxy = ''
    route {
      request_body {
        max_size 1
      }
      @retiredSetupJob not file {
        root /run
        try_files /nas-setup-api/
      }
      respond @retiredSetupJob "There is no setup job available." 404
      reverse_proxy unix//run/nas-setup-api/capability.sock {
        transport http {
          dial_timeout 5s
          response_header_timeout 60s
        }
      }
    }
  '';
in
{
  # Anyone can reach these: Authentik cannot sign a browser in while setup
  # rebuilds it. The API checks the capability in a request header, so the
  # capability never reaches a log as part of a URL. Each route is a handle of
  # its own, because Caddy sorts a path list behind /setup/api/*.
  capabilityRoutes = ''
    handle /setup/api/first-start/job {
      ${capabilityProxy}
    }
    handle /setup/api/reboot {
      ${capabilityProxy}
    }
  '';
  # For use after forward authentication. Caddy collects the body first, so a
  # slow client holds a connection to Caddy but none of the few to the API.
  submissionProxy = ''
    request_body {
      max_size 128KiB
    }
    reverse_proxy unix//run/nas-setup-api/setup.sock {
      request_buffers 128KiB
      transport http {
        dial_timeout 5s
        response_header_timeout 330s
      }
    }
  '';
}
