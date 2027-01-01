# Check the evaluated unit graph of one NixOS configuration and return its
# problems. scripts/nix-config-matrix.sh applies this to every supported
# profile; unit-graph-eval.nix proves that each rule can fail.
{ config, lib, ... }:

let
  inherit (config) systemd;
  toSet = names: lib.genAttrs names (_: true);

  # systemd adds these orderings itself, so a cycle through them is absent from
  # the declared dependencies.
  implicit = {
    service.after = [ "sysinit.target" "basic.target" ];
    socket = { after = [ "sysinit.target" ]; before = [ "sockets.target" ]; };
    path = { after = [ "sysinit.target" ]; before = [ "paths.target" ]; };
    timer = { after = [ "sysinit.target" ]; before = [ "timers.target" ]; };
    target = { };
  };
  hasDefaultDependencies = unit: !(lib.elem (unit.unitConfig.DefaultDependencies or true) [ false "no" "false" ]);
  collect = kind: units: lib.mapAttrs' (name: unit:
    let
      defaults = lib.optionalAttrs (hasDefaultDependencies unit) implicit.${kind};
      activates = lib.optional (kind != "service" && kind != "target") (
        { socket = unit.socketConfig or { }; path = unit.pathConfig or { }; timer = unit.timerConfig or { }; }.${kind}
          .${if kind == "socket" then "Service" else "Unit"} or "${name}.service"
      );
    in
    lib.nameValuePair "${name}.${kind}" {
      required = unit.requires ++ unit.requisite ++ unit.bindsTo;
      wanted = unit.wants;
      neededBy = unit.requiredBy;
      wantedBy = unit.wantedBy;
      after = unit.after ++ defaults.after or [ ];
      before = unit.before ++ defaults.before or [ ] ++ activates;
      conditions = lib.attrNames (lib.filterAttrs
        (name: value: lib.hasPrefix "Condition" name && value != [ ] && value != null) (unit.unitConfig or { }));
      isTarget = kind == "target";
    }) (lib.filterAttrs (_: unit: unit.enable) units);
  declared = collect "service" systemd.services
    // collect "socket" systemd.sockets
    // collect "path" systemd.paths
    // collect "timer" systemd.timers
    // collect "target" systemd.targets;
  nothing = {
    required = [ ]; wanted = [ ]; neededBy = [ ]; wantedBy = [ ];
    after = [ ]; before = [ ]; conditions = [ ]; isTarget = true;
  };
  units = lib.genAttrs [ "sockets.target" "paths.target" "timers.target" ] (_: nothing) // declared // {
    "basic.target" = nothing // (declared."basic.target" or { }) // {
      after = [ "sysinit.target" "sockets.target" "paths.target" ] ++ (declared."basic.target".after or [ ]);
    };
  };

  # Reverse every edge once instead of searching all units for each of them.
  reverse = field: lib.zipAttrs (lib.concatLists (lib.mapAttrsToList
    (name: unit: map (other: { ${other} = name; }) unit.${field}) units));
  neededBy = reverse "neededBy";
  wantedBy = reverse "wantedBy";
  orderedBefore = reverse "before";
  requiredOf = name: lib.unique ((units.${name}.required or [ ]) ++ (neededBy.${name} or [ ]));
  # A target is ordered after everything it pulls in.
  afterOf = name:
    (units.${name}.after or [ ])
    ++ (orderedBefore.${name} or [ ])
    ++ lib.optionals (units.${name}.isTarget or false)
      (requiredOf name ++ units.${name}.wanted ++ (wantedBy.${name} or [ ]));
  after = lib.mapAttrs (name: _: toSet (afterOf name)) units;

  ordering = lib.toposort (first: second: after.${second} ? ${first}) (lib.attrNames units);
  requirements = root: lib.sort lib.lessThan (lib.filter (name: name != root) (map (item: item.key) (lib.genericClosure {
    startSet = [ { key = root; } ];
    operator = item: map (name: { key = name; }) (requiredOf item.key);
  })));

  storage = [ "nas-storage-mount-guard.service" "nas-storage-unlock.service" ];
  # Everything whose failure may stop the unit named on the left. An optional
  # application, monitoring or onboarding must never appear on the right.
  essential = {
    "nas-protected-services.target" = storage ++ [
      "authentik-migrate.service"
      "authentik-worker.service"
      "authentik.service"
      "caddy.service"
      "nas-authentik-blueprints.service"
      "nas-authentik-bootstrap-secrets.service"
      "nas-control-plane-prepare.service"
      "nas-caddy-select.service"
      "postgresql-setup.service"
      "postgresql.service"
    ]
    # Only a disposable account of a NAS without setup; it is skipped afterwards.
    ++ lib.optional config.nas.firstStart.enable "nas-first-login.service"
    ++ lib.optional (systemd.services ? nas-installation-input-validation) "nas-installation-input-validation.service";
    "nas-managed-services-reconcile.service" = storage ++ [
      "firewalld.service"
      "nas-containers-storage-check.service"
      "nas-managed-services-seed.service"
    ];
    "copyparty.service" = storage ++ [ "nas-copyparty-share-root.service" ];
    "caddy.service" = [ "nas-caddy-select.service" ];
    "nas-cockpit-sso.service" = [ "nas-cockpit-sso.socket" ];
    "nas-cockpit-gate.service" = [ "nas-cockpit-gate.socket" ];
    "nas-unlock-api.service" = [ ];
  };
  # systemd reports a start that a condition skipped as a success, and a unit
  # that requires it starts anyway. These are the skips that are correct: before
  # setup, or behind the mount assertion of the guard.
  allowedConditions = {
    "nas-first-login.service" = [ "ConditionPathExists" ];
    "authentik-migrate.service" = [ "ConditionPathExists" ];
    "authentik-worker.service" = [ "ConditionPathExists" ];
    "authentik.service" = [ "ConditionPathExists" ];
    "nas-storage-mount-guard.service" = [ "ConditionPathExists" ];
    "nas-storage-unlock.service" = [ "ConditionPathExists" ];
    "nas-managed-services-reconcile.service" = [ "ConditionPathExists" ];
    "nas-managed-services-seed.service" = [ "ConditionPathIsMountPoint" ];
    "nas-containers-storage-check.service" = [ "ConditionPathIsMountPoint" ];
    "nas-copyparty-share-root.service" = [ "ConditionPathIsMountPoint" ];
    "copyparty.service" = [ "ConditionPathExists" "ConditionPathIsMountPoint" ];
  };
  # The programs of the seed. Managed Services V2 decides whether they run, so
  # only a helper that starts with the program may pull it in.
  applications = [ "copyparty.service" "syncthing.service" "vaultwarden.service" "podman-nut-webgui.service" ];
  wantedOf = name: units.${name}.wanted ++ (wantedBy.${name} or [ ]);
  startersOf = name: lib.filter (other: lib.elem name (requiredOf other ++ wantedOf other)) (lib.attrNames units);
  roots = lib.filter (root: units ? ${root}) (lib.attrNames essential);
  essentialUnits = lib.unique (lib.concatMap (root: [ root ] ++ requirements root) roots);

  cycles = lib.optional (ordering ? cycle)
    "ordering cycle: ${lib.concatStringsSep " -> " (ordering.cycle ++ ordering.loops)}";
  missingRoots = map (root: "essential unit ${root} is not defined")
    (lib.filter (root: !(units ? ${root})) (lib.attrNames essential));
  dependencyProblems = lib.concatMap (root:
    map (name: "${root} must not depend on ${name}") (lib.subtractLists essential.${root} (requirements root))
    ++ map (name: "${root} no longer requires ${name}") (lib.subtractLists (requirements root) essential.${root})) roots;
  unordered = lib.concatMap (name: map (required: "${name} requires ${required} but may start before it")
    (lib.filter (required: !(after.${name} ? ${required})) (requiredOf name)))
    (lib.filter (name: units ? ${name}) essentialUnits);
  silentSkips = lib.concatMap (name: map (condition: "${name} hides a fault behind ${condition}; use the matching Assert")
    (lib.subtractLists (allowedConditions.${name} or [ ]) (units.${name}.conditions or [ ]))) essentialUnits;
  applicationStarts = lib.concatMap (name: map (starter: "${starter} would start ${name} after an administrator turned it off")
    (lib.filter (starter: startersOf starter != [ name ]) (startersOf name))) applications;
  # Locking stops nas-protected-services.target. What reads the pool or the
  # secrets has to stop with it: an open file keeps the pool from closing.
  stopsWith = name: unit: unit.requires ++ unit.requisite ++ unit.bindsTo ++ (unit.partOf or [ ])
    ++ (neededBy.${name} or [ ]);
  stopRoots = name: map (item: item.key) (lib.genericClosure {
    startSet = [ { key = name; } ];
    operator = item: let service = lib.removeSuffix ".service" item.key; in
      map (key: { inherit key; }) (lib.optionals (lib.hasSuffix ".service" item.key && systemd.services ? ${service})
        (stopsWith item.key systemd.services.${service}));
  });
  protectedMarks = [ "/run/nas-secret-runtime" config.nas.storageRoot ];
  unitText = unit: builtins.unsafeDiscardStringContext (builtins.toJSON [
    (unit.serviceConfig or { }) (unit.environment or { }) (unit.script or "") (unit.preStart or "") (unit.unitConfig or { })
  ]);
  usesProtected = unit: lib.intersectLists unit.after [ "nas-storage-mount-guard.service" "nas-protected-services.target" ] != [ ]
    || lib.any (mark: lib.hasInfix mark (unitText unit)) protectedMarks;
  storageChoiceFile = "/var/lib/nas-storage/choice.env";
  # Unwrapped commands and scripts that read NAS_STORAGE_* from the unit's
  # environment rather than sourcing choice.env through a wrapper.
  directStorageMarks = [
    "/bin/nas-old-versions"
    "/bin/nas-disk-test"
    "/bin/nas-power off"
    "/bin/nas-cloud-sync"
    "/bin/nas-v2 application-api"
    "/bin/nas-managed-services-control"
    "nas-backup-tree-prepare"
    "nas-backup-tree-remove"
    "NAS_V2_STORAGE_TOOLS"
  ];
  # Without the hash, which can contain any three letters.
  packageName = path: builtins.substring 44 (-1) (builtins.unsafeDiscardStringContext (toString path));
  usesDirectStorage = name: unit:
    lib.any (mark: lib.hasInfix mark (unitText unit)) directStorageMarks
    || (lib.hasPrefix "nas-" name && lib.any (p: lib.hasInfix "zfs" (packageName p)) (unit.path or [ ]));
  hasStorageChoice = unit:
    lib.elem "-${storageChoiceFile}" (lib.toList (unit.serviceConfig.EnvironmentFile or [ ]))
    || lib.hasInfix storageChoiceFile (unit.script or "")
    || lib.hasInfix storageChoiceFile (unit.preStart or "");
  missingStorageChoice = lib.concatMap (name: lib.optional
    (usesDirectStorage name systemd.services.${name} && !hasStorageChoice systemd.services.${name})
    "${name}.service uses storage without loading ${storageChoiceFile}")
    (lib.attrNames (lib.filterAttrs (_: unit: unit.enable) systemd.services));
  survivesLock = {
    # It unlocks the NAS.
    nas-unlock-api = true;
    # They only test whether the NAS is unlocked.
    nas-managed-services-dirty = true;
    nas-managed-services-source-dirty = true;
    # It holds the lock of the desired state on the pool only while Caddy loads
    # its configuration. The lock of the pool tries again until it can unmount.
    nas-caddy-select-applications = true;
    # It has ended long before, and no process of it remains.
    nas-managed-services-seed = true;
  };
  openAfterLock = lib.concatMap (name: lib.optional
    (!(survivesLock ? ${name}) && !lib.elem "nas-protected-services.target" (stopRoots "${name}.service"))
    "${name}.service uses the pool or the secrets but keeps running when the NAS is locked")
    (lib.attrNames (lib.filterAttrs (_: unit: unit.enable && usesProtected unit) systemd.services));
  # systemd follows the link and watches the generation behind it, so it misses
  # the moment when the link names another one.
  generationLinks = map (name: "/run/nas-control/${name}") [ "current" "applied" "settled" ];
  blindWatches = lib.concatMap (name: map (path: "${name}.path cannot notice that ${path} names another generation")
    (lib.filter (path: lib.any (link: path == link || lib.hasPrefix "${link}/" path) generationLinks)
      (lib.concatMap (kind: lib.toList (systemd.paths.${name}.pathConfig.${kind} or [ ])) [ "PathChanged" "PathModified" ])))
    (lib.attrNames systemd.paths);
  # postgresql.service is ready before postgresql-setup.service has created the
  # databases and their owners.
  earlyClients = map (name: "${name} may start before its database exists; depend on postgresql-setup.service")
    (lib.filter (name: !lib.elem name [ "postgresql-setup.service" "postgresql.target" "nas-protected-services.target" ])
      (startersOf "postgresql.service"));
  # An unlock stops the target and checks that its members stay stopped. A timer that
  # keeps running can start one in between.
  lockTarget = "nas-protected-services.target";
  strayTimers = map (name: "${name}.timer can start its service while ${lockTarget} is stopped")
    (lib.filter (name:
      let
        timer = systemd.timers.${name};
        service = lib.removeSuffix ".service" (timer.timerConfig.Unit or name);
      in
      (timer.enable or true)
      && lib.elem lockTarget (systemd.services.${service}.partOf or [ ])
      && !lib.elem lockTarget (timer.partOf or [ ]))
      (lib.attrNames systemd.timers));
in
strayTimers ++ earlyClients ++ blindWatches ++ missingStorageChoice ++ openAfterLock ++ cycles ++ missingRoots ++ dependencyProblems ++ unordered ++ silentSkips ++ applicationStarts
