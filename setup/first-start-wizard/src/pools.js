import { diskSize } from './disks.js';

// The pools on the disks that the appliance has not imported.
export const importablePools = (options) => (options?.poolPresent ? [] : options?.importable || []);

// A name for a new pool that no pool on the disks has.
export const freePoolName = (options) => {
  const taken = importablePools(options).map((pool) => pool.name);
  let name = options.pool;
  for (let number = 2; taken.includes(name); number += 1) name = `${options.pool}${number}`;
  return name;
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
export const importProblem = (dataset, inspection) => {
  if (inspection.blocking.length) {
    return `This ZFS version can only read the pool. It uses: ${inspection.blocking.join(', ')}. ` +
      'Keep using it on the system that made it, or copy the data to a new pool.';
  }
  if (inspection.volumes.some((volume) => volume.name === dataset)) {
    return `The pool already has the dataset ${dataset}. Choose another name for the dataset of the appliance, ` +
      'unless this appliance made it.';
  }
  return '';
};
