{ lib }:

let
  assertionsFor = {
    backup ? true,
    installationReady ? false,
    replication ? false,
    fixture ? false,
    keepassDatabase ? "/var/lib/nas-control-plane/nas-secrets/NAS.kdbx",
  }: (import ../../modules/nas/internal/backup-policy.nix {
    inherit lib;
    requireIndependentCopy = !fixture;
  } {
    inherit installationReady;
    zfsReplication = { enable = replication; target = "backup:tank/nas"; };
    zfsPool = "tank";
    zfsRoot = "/tank";
    secrets = { inherit keepassDatabase; };
    backup = { enable = backup; restoreVerification.enable = true; };
  });
  failures = args: map (assertion: assertion.message)
    (lib.filter (assertion: !assertion.assertion) (assertionsFor args).assertions);
  ready = "installationReady requires nas.backup.enable or ZFS replication.";

  checks = {
    backupIsReady = failures { installationReady = true; } == [ ];
    replicationIsReady = failures { backup = false; replication = true; installationReady = true; } == [ ];
    nothingIsNotReady = failures { backup = false; installationReady = true; } == [ ready ];
    fixtureSkipsReadiness = failures { backup = false; installationReady = true; fixture = true; } == [ ];
    disabledBackupIsAllowedBefore = failures { backup = false; } == [ ];
    relativeDatabaseRejected = lib.length (failures { keepassDatabase = "NAS.kdbx"; }) == 1;
    disabledBackupHasNoRestoreCheck = !(assertionsFor { backup = false; }).runtime.restoreVerification;
    replicationTargetOnlyWhenEnabled =
      (assertionsFor { }).runtime.replicationTarget == ""
      && (assertionsFor { replication = true; }).runtime.replicationTarget == "backup:tank/nas";
  };
  failed = lib.attrNames (lib.filterAttrs (_: passed: !passed) checks);
in
assert lib.assertMsg (failed == [ ]) ("backup policy cases failed: " + lib.concatStringsSep ", " failed);
checks
