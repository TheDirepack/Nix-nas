{ config, lib, ... }:

{
  # A failure that nobody hears about is found when the data is needed.
  nas.alerting.enable = lib.mkDefault true;
  nas.observability = {
    enable = lib.mkDefault true;
    grafana.enable = lib.mkDefault true;
    ntfy.enable = lib.mkDefault config.nas.alerting.enable;
  };
}
