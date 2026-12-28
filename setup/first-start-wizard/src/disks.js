// The number of disks each pool layout needs; setuprule.MinimumDevices decides.
export const LAYOUTS = [
  { value: 'single', name: 'Single disk', label: 'Single disk without redundancy', minimum: 1, maximum: 1 },
  { value: 'mirror', name: 'Mirror', label: 'Mirror (at least 2 disks)', minimum: 2 },
  { value: 'raidz1', name: 'RAIDZ1', label: 'RAIDZ1 (at least 3 disks)', minimum: 3 },
  { value: 'raidz2', name: 'RAIDZ2', label: 'RAIDZ2 (at least 4 disks)', minimum: 4 },
  { value: 'raidz3', name: 'RAIDZ3', label: 'RAIDZ3 (at least 5 disks)', minimum: 5 },
  { value: 'stripe', name: 'Stripe', label: 'Stripe without redundancy (at least 2 disks)', minimum: 2 },
];

export const layoutFits = ({ minimum, maximum }, count) => count >= minimum && (!maximum || count <= maximum);

// One disk failure must not lose the pool when there are enough disks for it.
export const recommendedLayout = (count) => {
  if (count < 2) return 'single';
  if (count === 2) return 'mirror';
  return count < 5 ? 'raidz1' : 'raidz2';
};

// One line per proposal of the appliance; storagePresets in go/internal/nassetup makes them.
export const presetLabel = (preset) => {
  const layout = LAYOUTS.find(({ value }) => value === preset.topology);
  const count = preset.devices.length;
  const survives = preset.spare
    ? `nothing is lost when ${preset.spare === 1 ? 'one disk fails' : `${preset.spare} disks fail`}`
    : 'everything is lost when a disk fails';
  return `${layout.name} on ${count === 1 ? 'one disk' : `${count} disks`} — about ${diskSize(preset.size)} for data, ${survives}`;
};

// The proposal that the settings still match, or -1 after a change.
export const matchingPreset = (presets, { devices, topology }) =>
  presets.findIndex(
    (preset) =>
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
