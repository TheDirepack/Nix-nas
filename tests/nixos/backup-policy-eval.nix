{ lib }:

let
  policyFor = requireIndependentCopy: import ../../modules/nas/internal/backup-policy.nix {
    inherit lib requireIndependentCopy;
  };
  repositoryFile = "/run/secrets/restic-repository";
  rcloneConfig = "/run/secrets/rclone.conf";
  cfgFor = {
    backup ? { },
    installationReady ? false,
    replication ? false,
  }: {
    inherit installationReady;
    zfsReplication.enable = replication;
    zfsPool = "tank";
    zfsRoot = "/tank";
    secrets.keepassDatabase = "/var/lib/nas-control-plane/nas-secrets/NAS.kdbx";
    backup = lib.recursiveUpdate {
      enable = true;
      passwordFile = "/run/secrets/restic-password";
      repositoryFile = "";
      localRepository = "";
      rcloneConfigFile = "";
      allowSamePoolRepository = false;
      restoreVerification.enable = true;
    } backup;
  };
  policy = { fixture ? false, ... }@args: policyFor (!fixture) (cfgFor (builtins.removeAttrs args [ "fixture" ]));
  failures = args: map (assertion: assertion.message) (lib.filter (assertion: !assertion.assertion) (policy args).assertions);
  messages = lib.listToAttrs (lib.zipListsWith
    (name: assertion: lib.nameValuePair name assertion.message)
    [ "password" "local" "ready" "rclone" "paths" ]
    (policy { }).assertions);

  checks = {
    messageNamesCoverEveryAssertion = lib.length (policy { }).assertions == lib.length (lib.attrNames messages);
    repositoryFileIsInstallationReady =
      failures { backup.repositoryFile = repositoryFile; installationReady = true; } == [ ];
    implicitLocalRepositoryRejected = failures { } == [ messages.local ];
    acknowledgedLocalRepositoryIsRollbackOnly = failures { backup.allowSamePoolRepository = true; } == [ ];
    acknowledgedLocalRepositoryIsNotInstallationReady =
      failures { backup.allowSamePoolRepository = true; installationReady = true; } == [ messages.ready ];
    explicitLocalRepositoryIsNotIndependent =
      failures { backup.localRepository = "/mnt/usb/restic"; installationReady = true; }
      == [ messages.local messages.ready ];
    replicationSatisfiesInstallationReady =
      failures { backup.allowSamePoolRepository = true; installationReady = true; replication = true; } == [ ];
    disabledBackupIsNotInstallationReady = failures { backup.enable = false; installationReady = true; } == [ messages.ready ];
    disabledBackupWithReplicationIsInstallationReady =
      failures { backup.enable = false; installationReady = true; replication = true; } == [ ];
    disabledBackupDoesNotRequireAcknowledgement = failures { backup.enable = false; } == [ ];
    readinessFixtureSkipsOnlyTheReadinessGate =
      failures { installationReady = true; fixture = true; } == [ messages.local ];
    rcloneConfigWithRepositoryFile =
      failures { backup.repositoryFile = repositoryFile; backup.rcloneConfigFile = rcloneConfig; } == [ ];
    rcloneConfigWithoutRepositoryFileRejected =
      failures { backup.allowSamePoolRepository = true; backup.rcloneConfigFile = rcloneConfig; } == [ messages.rclone ];
    relativeRcloneConfigRejected =
      failures { backup.repositoryFile = repositoryFile; backup.rcloneConfigFile = "rclone.conf"; } == [ messages.paths ];
    relativeRepositoryFileRejected = failures { backup.repositoryFile = "restic-repository"; } == [ messages.paths ];
    missingPasswordRejected =
      failures { backup.repositoryFile = repositoryFile; backup.passwordFile = ""; } == [ messages.password messages.paths ];

    repositoryFilePolicy =
      let
        selected = policy { backup.repositoryFile = repositoryFile; };
      in
      !selected.usesLocalRepository
      && selected.independentCopyConfigured
      && selected.runtime.repositorySource == "repository-file"
      && selected.runtime.repositoryFile == repositoryFile
      && !(selected.runtime ? repository);
    localPolicy =
      let
        selected = policy { backup.allowSamePoolRepository = true; };
      in
      selected.usesLocalRepository
      && !selected.independentCopyConfigured
      && selected.runtime.repositorySource == "local"
      && selected.runtime.repositoryFile == null
      && selected.runtime.localRepository == "/tank/backups/restic-system";
    disabledRestoreVerificationInRuntime =
      !(policy { backup.enable = false; }).runtime.restoreVerification;
  };
  failed = lib.attrNames (lib.filterAttrs (_: passed: !passed) checks);
in
assert lib.assertMsg (failed == [ ]) ("backup policy cases failed: " + lib.concatStringsSep ", " failed);
checks
