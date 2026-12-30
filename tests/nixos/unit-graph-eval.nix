# Each rule of unit-graph.nix must report the fault it exists for.
{ lib }:

let
  unit = {
    enable = true;
    requires = [ ]; requisite = [ ]; bindsTo = [ ]; wants = [ ]; after = [ ]; before = [ ];
    requiredBy = [ ]; wantedBy = [ ]; unitConfig = { };
  };
  needs = names: unit // { requires = names; after = names; };
  sound = {
    services = {
      nas-storage-unlock = unit // { wants = [ "zfs.target" ]; after = [ "zfs.target" ]; };
      nas-storage-mount-guard = needs [ "nas-storage-unlock.service" ] // { partOf = [ "nas-protected-services.target" ]; };
      nas-copyparty-share-root = needs [ "nas-storage-mount-guard.service" ];
      copyparty = needs [ "nas-copyparty-share-root.service" ];
      nas-managed-services-seed = needs [ "nas-storage-mount-guard.service" ];
      nas-containers-storage-check = needs [ "nas-storage-mount-guard.service" ];
      firewalld = unit;
      nas-managed-services-reconcile = needs [
        "nas-managed-services-seed.service" "nas-containers-storage-check.service" "firewalld.service"
      ];
      nas-caddy-select = unit;
      caddy = needs [ "nas-caddy-select.service" ];
      nas-cockpit-sso = needs [ "nas-cockpit-sso.socket" ];
      nas-cockpit-gate = needs [ "nas-cockpit-gate.socket" ];
      nas-unlock-api = unit;
      nas-authentik-bootstrap-secrets = unit;
      nas-control-plane-prepare = needs [ "nas-authentik-bootstrap-secrets.service" ];
      nas-authentik-blueprints = unit;
      postgresql = needs [ "nas-control-plane-prepare.service" ];
      postgresql-setup = needs [ "postgresql.service" ];
      authentik-migrate = needs [ "postgresql-setup.service" "nas-authentik-blueprints.service" ];
      authentik-worker = needs [ "authentik-migrate.service" ];
      authentik = needs [ "authentik-worker.service" ];
      syncthing = unit;
      syncthing-init = needs [ "syncthing.service" ] // { wantedBy = [ "syncthing.service" ]; };
      grafana = unit // { wantedBy = [ "nas-protected-services.target" ]; };
    };
    sockets = { nas-cockpit-sso = unit; nas-cockpit-gate = unit; };
    paths = { };
    timers = { };
    targets = {
      zfs = unit;
      nas-protected-services = unit // {
        requires = [ "nas-storage-mount-guard.service" "authentik.service" "caddy.service" ];
      };
    };
  };
  problems = change: import ./unit-graph.nix {
    inherit lib;
    config = {
      nas = { storageRoot = "/tank"; firstStart.enable = false; };
      systemd = lib.recursiveUpdate sound change;
    };
  };
  finds = expected: change: lib.any (lib.hasPrefix expected) (problems change);
  checks = {
    soundGraphPasses = problems { } == [ ];
    cycle = finds "ordering cycle:" { services.firewalld.after = [ "nas-managed-services-reconcile.service" ]; };
    # A socket is ordered before basic.target and services after it.
    implicitCycle = finds "ordering cycle:" { sockets.nas-cockpit-sso.after = [ "firewalld.service" ]; };
    optionalMadeEssential = finds "nas-protected-services.target must not depend on grafana.service" {
      services.grafana.requiredBy = [ "nas-protected-services.target" ];
    };
    indirectDependency = finds "copyparty.service must not depend on authentik.service" {
      services.nas-copyparty-share-root = needs [ "nas-storage-mount-guard.service" "authentik.service" ];
    };
    lostRequirement = finds "copyparty.service no longer requires nas-storage-mount-guard.service" {
      services.nas-copyparty-share-root.requires = [ ];
    };
    unorderedRequirement = finds "caddy.service requires nas-caddy-select.service but may start before it" {
      services.caddy.after = [ ];
    };
    silentSkip = finds "authentik.service hides a fault behind ConditionPathExists" {
      services.authentik.unitConfig.ConditionPathExists = "/run/nas-authentik/environment";
    };
    applicationStart = finds "nas-syncthing-sync.service would start syncthing.service" {
      services.nas-syncthing-sync = needs [ "syncthing.service" ];
    };
    openAfterLock = finds "nas-syncthing-sync.service uses the pool or the secrets but keeps running" {
      services.nas-syncthing-sync = unit // { serviceConfig.ReadWritePaths = [ "/tank/syncthing" ]; };
    };
    earlyClient = finds "nas-dump.service may start before its database exists" {
      services.nas-dump = needs [ "postgresql.service" ];
    };
    strayTimer = finds "nas-hourly.timer can start its service while nas-protected-services.target is stopped" {
      services.nas-hourly = unit // { partOf = [ "nas-protected-services.target" ]; };
      timers.nas-hourly = unit // { timerConfig.OnCalendar = "hourly"; };
    };
    blindWatch = finds "nas-follow.path cannot notice that /run/nas-control/settled" {
      paths.nas-follow = unit // { pathConfig.PathChanged = "/run/nas-control/settled"; };
    };
    missingUnit = finds "essential unit nas-unlock-api.service is not defined" {
      services.nas-unlock-api.enable = false;
    };
    missingStorageChoice = finds "nas-disk-test@.service uses storage without loading /var/lib/nas-storage/choice.env" {
      services."nas-disk-test@" = unit // { serviceConfig.ExecStart = "/nix/store/x/bin/nas-disk-test %i"; };
    };
    storageChoiceLoaded = !finds "nas-disk-test@.service uses storage" {
      services."nas-disk-test@" = unit // {
        serviceConfig = {
          ExecStart = "/nix/store/x/bin/nas-disk-test %i";
          EnvironmentFile = "-/var/lib/nas-storage/choice.env";
        };
      };
    };
  };
  failed = lib.attrNames (lib.filterAttrs (_: passed: !passed) checks);
in
if failed == [ ] then checks else throw "unit graph checks failed: ${lib.concatStringsSep ", " failed}"
