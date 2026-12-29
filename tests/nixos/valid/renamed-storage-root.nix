# A configuration from before the storage backends names the folder of the pool
# nas.zfsRoot. An update must build it unchanged.
{ config, ... }:
{
  nas.zfsRoot = "/vault";
  assertions = [
    {
      assertion = config.nas.storageRoot == "/vault";
      message = "nas.zfsRoot must still set nas.storageRoot.";
    }
  ];
}
