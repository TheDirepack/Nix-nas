// Pure text and choices of the disks page.

// Decimal units as on the label of the disk, written as the first-start wizard
// writes them (setup/first-start-wizard/src/disks.js).
export function diskSize(bytes) {
  const size = Number(bytes);
  if (!size) return "unknown size";
  const units = ["B", "kB", "MB", "GB", "TB", "PB"];
  const unit = Math.min(units.length - 1, Math.floor(Math.log10(size) / 3));
  return `${Number((size / 1000 ** unit).toFixed(1))} ${units[unit]}`;
}

export function diskName(disk) {
  return disk.serial || disk.path.split("/").pop();
}

export function diskLabel(disk) {
  return [diskName(disk), diskSize(disk.size), disk.model].filter(Boolean).join(", ");
}

// The names of the layouts of go/internal/setuprule/topology.go.
const LAYOUTS = {
  single: "Single disk",
  stripe: "Stripe",
  mirror: "Mirror",
  raidz1: "RAIDZ1",
  raidz2: "RAIDZ2",
  raidz3: "RAIDZ3",
  raid1: "RAID1",
  raid1c3: "RAID1C3",
  raid1c4: "RAID1C4",
  raid10: "RAID10",
  raid0: "RAID0",
};
const SPACE_WIDEN_LAYOUTS = new Set(["raid1", "raid1c3", "raid1c4", "raid10", "raid0"]);

export function widenLabel(group) {
  const layout = group?.layout || "";
  return layout.startsWith("raidz") || SPACE_WIDEN_LAYOUTS.has(layout)
    ? "Add a disk for more space"
    : "Add a mirrored disk";
}
const ROLES = {special: "metadata", dedup: "deduplication", logs: "write log"};

export function groupTitle(group) {
  const layout = LAYOUTS[group.layout] || group.name;
  return ROLES[group.role] ? `${layout} for ${ROLES[group.role]}` : layout;
}

export function groupSafety(group) {
  if (group.role === "logs") return "";
  if (group.losses === 0) return "The pool is lost if one more disk fails.";
  return group.losses === 1 ? "One more disk may fail." : `${group.losses} more disks may fail.`;
}

// The level and text of a member of a pool.
export function memberState(member) {
  if (member.leaving) return ["warning", "Being replaced"];
  if (member.state !== "ONLINE") return ["failed", member.disk ? "Failed" : "Missing"];
  if (member.disk?.health === "failing") return ["failed", "About to fail"];
  if (member.errors > 0) return ["warning", `${member.errors} errors`];
  return ["ok", "Works"];
}

// Whether a disk rests, when the NAS lets idle disks sleep.
export function restText(disk) {
  const rest = disk?.sleep;
  if (!rest) return "";
  const wakes = rest.wakes === 1 ? "woke up once" : `woke up ${rest.wakes} times`;
  return `${rest.asleep ? "Sleeps" : "Runs"}${rest.wakes ? `, ${wakes} since the last start` : ""}`;
}

export function testState(test) {
  switch (test?.state) {
    case "running":
      return ["warning", `Testing: ${test.step || "starting"} ${test.percent}%`];
    case "passed":
      return ["ok", "Passed its test"];
    case "failed":
      return ["failed", `Failed its test: ${(test.notes || []).at(-1) || "no reason"}`];
    case "stopped":
      return ["neutral", "Test did not finish"];
    default:
      return ["neutral", "Not tested"];
  }
}

export function taskText(pool) {
  if (pool.task === "resilver") return `Copying data to a new disk: ${pool.percent}%`;
  if (pool.task === "expansion") return `Moving data for a larger group: ${pool.percent}%`;
  return "";
}

// A disk under test or in use cannot be chosen.
export function usableDisks(overview) {
  return (overview?.unused || []).filter((disk) => !disk.refusal && disk.test?.state !== "running");
}

// The layouts that a new group can have, and how many disks each needs at
// least. Only a ZFS pool takes another group, and never a stripe (AllowGroup in
// go/internal/storageplanrule).
export const NEW_GROUPS = [
  ["mirror", "Mirror", 2],
  ["raidz1", "RAIDZ1", 3],
  ["raidz2", "RAIDZ2", 4],
  ["raidz3", "RAIDZ3", 5],
  ["single", "Single disk", 1],
];

export function choiceComplete(action, layout, disks) {
  if (action === "add") {
    const least = NEW_GROUPS.find(([id]) => id === layout)?.[2] ?? Infinity;
    return layout === "single" ? disks.length === 1 : disks.length >= least;
  }
  return disks.length === 1;
}

// Says why the chosen disks cannot make a single disk, or "".
export function choiceHint(action, layout, disks) {
  return action === "add" && layout === "single" && disks.length > 1
    ? `A single disk takes one disk, and ${disks.length} are chosen. Clear the others, or choose another layout.`
    : "";
}

export function confirmed(plan, typed) {
  return plan.erases.every((disk, index) => (typed[index] || "").trim() === disk.name);
}

// Which pool disk changes the chosen backend supports.
export function diskCapabilities(overview = {}) {
  const caps =
    overview?.capabilities &&
    typeof overview.capabilities === "object" &&
    !Array.isArray(overview.capabilities)
      ? overview.capabilities
      : {};
  return {
    replace: caps.replaceDisk === true,
    widen: caps.widenGroup === true,
    add: caps.addGroup === true,
    grow: caps.growGroup === true,
  };
}
