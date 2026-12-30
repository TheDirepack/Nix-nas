export const BACKEND_NAMES = {
  zfs: 'ZFS',
  btrfs: 'Btrfs',
};

// The number of disks each pool layout needs; setuprule.MinimumDevices decides.
export const LAYOUTS = [
  { value: 'single', name: 'Single disk', label: 'Single disk without redundancy', minimum: 1, maximum: 1 },
  { value: 'mirror', name: 'Mirror', label: 'Mirror (at least 2 disks)', minimum: 2 },
  { value: 'raidz1', name: 'RAIDZ1', label: 'RAIDZ1 (at least 3 disks)', minimum: 3 },
  { value: 'raidz2', name: 'RAIDZ2', label: 'RAIDZ2 (at least 4 disks)', minimum: 4 },
  { value: 'raidz3', name: 'RAIDZ3', label: 'RAIDZ3 (at least 5 disks)', minimum: 5 },
  { value: 'stripe', name: 'Stripe', label: 'Stripe without redundancy (at least 2 disks)', minimum: 2 },
];

export const BTRFS_LAYOUTS = [
  { value: 'single', name: 'Single disk', label: 'Single disk without redundancy', minimum: 1, maximum: 1 },
  { value: 'raid1', name: 'RAID1', label: 'RAID1 (2 copies, at least 2 disks, mixed sizes allowed)', minimum: 2 },
  { value: 'raid1c3', name: 'RAID1C3', label: 'RAID1C3 (3 copies, at least 3 disks, mixed sizes allowed)', minimum: 3 },
  { value: 'raid1c4', name: 'RAID1C4', label: 'RAID1C4 (4 copies, at least 4 disks, mixed sizes allowed)', minimum: 4 },
  { value: 'raid10', name: 'RAID10', label: 'RAID10 (at least 4 disks)', minimum: 4 },
  { value: 'raid0', name: 'RAID0', label: 'RAID0 without redundancy (at least 2 disks)', minimum: 2 },
];

export const layoutsFor = (backend) => (backend === 'btrfs' ? BTRFS_LAYOUTS : LAYOUTS);

export const findLayout = (topology, backend) =>
  layoutsFor(backend).find(({ value }) => value === topology) ||
  LAYOUTS.find(({ value }) => value === topology) ||
  BTRFS_LAYOUTS.find(({ value }) => value === topology);

export const layoutFits = (layout, count) =>
  Boolean(layout) && count >= layout.minimum && (!layout.maximum || count <= layout.maximum);

// One disk failure must not lose the pool when there are enough disks for it.
export const recommendedLayout = (count, backend = 'zfs') => {
  if (backend === 'btrfs') {
    if (count < 2) return 'single';
    return count < 5 ? 'raid1' : 'raid1c3';
  }
  if (count < 2) return 'single';
  if (count === 2) return 'mirror';
  return count < 5 ? 'raidz1' : 'raidz2';
};

// The disks and layout after a disk is chosen or cleared. A layout that the
// operator chose stays, and layoutFits says when it no longer fits.
export const toggledDisk = ({ devices, topology, backend, manualLayout }, device, checked) => {
  const next = checked ? [...devices, device] : devices.filter((path) => path !== device);
  return { devices: next, topology: manualLayout ? topology : recommendedLayout(next.length, backend) };
};

// One line per proposal of the appliance; storagePresets in go/internal/nassetup makes them.
export const presetLabel = (preset) => {
  const layout = findLayout(preset.topology, preset.backend);
  const count = preset.devices.length;
  const survives = preset.spare
    ? `nothing is lost when ${preset.spare === 1 ? 'one disk fails' : `${preset.spare} disks fail`}`
    : 'everything is lost when a disk fails';
  const backendPrefix = preset.backend ? `${BACKEND_NAMES[preset.backend] || preset.backend} ` : '';
  const mixedSuffix = preset.mixed ? ' (disks of different sizes)' : '';
  return `${backendPrefix}${layout.name} on ${count === 1 ? 'one disk' : `${count} disks`}${mixedSuffix} — about ${diskSize(preset.size)} for data, ${survives}`;
};

// The proposal that the settings still match, or -1 after a change.
export const matchingPreset = (presets, { backend, devices, topology }) =>
  presets.findIndex(
    (preset) =>
      (!preset.backend || !backend || preset.backend === backend) &&
      preset.topology === topology &&
      preset.devices.length === devices.length &&
      preset.devices.every((device) => devices.includes(device)),
  );

// Disk vendors print decimal units on the label.
export const diskSize = (bytes) => {
  const size = Number(bytes);
  if (!size) return '';
  const units = ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];
  const unit = Math.min(units.length - 1, Math.floor(Math.log10(size) / 3));
  return `${Number((size / 1000 ** unit).toFixed(1))} ${units[unit]}`;
};

export const diskUsable = (device) => Boolean(device.available && !device.refusal);

export const diskLabel = (device) =>
  [
    device.stablePath,
    device.model,
    device.serial && `serial ${device.serial}`,
    diskSize(device.size),
    device.contents?.length && `holds ${device.contents.join(', ')}`,
    !device.available && 'unavailable (in use or read-only)',
    device.refusal && `cannot be used: ${device.refusal}`,
  ]
    .filter(Boolean)
    .join(' — ');

// The kernel counts sectors of 512 bytes whatever the disk uses.
export const plannedDevice = (storage, device) => {
  const identity = (storage.deviceIdentities || []).find((item) => item.path === device);
  const size = identity ? diskSize(Number(identity.size) * 512) : '';
  return size ? `${device} (${size})` : device;
};
