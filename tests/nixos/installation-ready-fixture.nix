{ ... }:

{
  # Test machines use disposable disks, isolated networking and synthetic backup state.
  _module.args.nasInstallationReadyTestFixture = true;
}
