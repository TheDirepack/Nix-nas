# Caddy routes to the socket of nas-setup-api.service. The path must match
# application-services.nix. The API checks the setup code of each request itself.
let
  # Neither route takes a body. Caddy has no smaller limit than one byte:
  # zero means none. The file matcher opens what it looks for and cannot open a
  # socket, so it asks for the runtime directory, which stops with the service.
  jobProxy = ''
    route {
      request_body {
        max_size 1
      }
      @retiredSetupJob not file {
        root /run
        try_files /nas-setup-api/
      }
      respond @retiredSetupJob "There is no setup job available." 404
      reverse_proxy unix//run/nas-setup-api/setup.sock {
        transport http {
          dial_timeout 5s
          response_header_timeout 60s
        }
      }
    }
  '';
in
{
  # What the open wizard page still needs after setup has replaced the pages.
  jobRoutes = ''
    handle /setup/api/first-start/job {
      ${jobProxy}
    }
    handle /setup/api/reboot {
      ${jobProxy}
    }
  '';
  # Admits a request whose password is the setup code. Without it, the answer makes
  # the browser ask. The body stays at Caddy until then.
  login = ''
    forward_auth unix//run/nas-setup-api/setup.sock {
      uri /setup/api/login?
    }
  '';
  # For use after the login. Caddy collects the body first, so a slow client
  # holds a connection to Caddy but none of the few to the API.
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
