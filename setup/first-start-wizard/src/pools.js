import { diskSize } from './disks.js';

// The pools on the disks that the appliance has not imported. Only the one with
// the configured name can become its pool.
export const importablePools = (options) => {
  const pools = options?.poolPresent ? [] : options?.importable || [];
  return {
    own: pools.find((pool) => pool.name === options.pool) || null,
    others: pools.filter((pool) => pool.name !== options.pool),
  };
};

const KEYS = { passphrase: 'locked with a passphrase', hex: 'locked with a key', raw: 'locked with a key' };

export const volumeLabel = (volume) =>
  [
    volume.name,
    diskSize(volume.used),
    volume.kind === 'volume' && 'block device, not a folder',
    volume.key && (KEYS[volume.key] || 'encrypted'),
  ]
    .filter(Boolean)
    .join(' — ');

// What stands in the way of the import, or nothing.
export const importProblem = (options, inspection) => {
  if (inspection.blocking.length) {
    return `This ZFS version can only read the pool. It uses: ${inspection.blocking.join(', ')}. ` +
      'Keep using it on the system that made it, or copy the data to a new pool.';
  }
  if (inspection.volumes.some((volume) => volume.name === options.dataset)) {
    return `The pool already has the dataset ${options.dataset}, which the appliance needs for itself. ` +
      'Set nas.zfsDataset in /etc/nixos/machine/local.nix to a name that is free, unless this appliance made the dataset.';
  }
  return '';
};
