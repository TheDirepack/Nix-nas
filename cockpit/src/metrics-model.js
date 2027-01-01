// The time spans of nas-cockpit-api metrics, with their length in seconds.
export const SPANS = [
  ["6h", "6 hours", 6 * 3600],
  ["24h", "24 hours", 24 * 3600],
  ["7d", "7 days", 7 * 24 * 3600],
  ["30d", "30 days", 30 * 24 * 3600],
];

const CHARTS = {
  cpu: {title: "Processor", unit: "%", line: "Busy", empty: "No measurements in this time."},
  memory: {title: "Memory", unit: "%", line: "In use", empty: "No measurements in this time."},
  space: {
    title: "Space in use",
    unit: "%",
    note: "The 8 fullest file systems.",
    empty: "No measurements in this time.",
  },
  temperature: {
    title: "Disk temperature",
    unit: "°C",
    note: "The 8 warmest disks. A sleeping disk is not measured.",
    empty: "No disk reported a temperature in this time.",
  },
  // The NAS sends this chart only when it has values.
  ups: {title: "UPS battery and load", unit: "%"},
};

const UPS_STATES = {
  OL: "On mains power",
  OB: "On battery",
  LB: "Battery nearly empty",
  RB: "Battery must be replaced",
  CHRG: "Charging",
  OVER: "Overloaded",
  BYPASS: "Bypass, so no protection",
  OFF: "Turned off",
  FSD: "Shutting down",
};
const UPS_ALARMS = ["OB", "LB", "RB", "OVER", "BYPASS", "OFF", "FSD"];

// The state of the UPS. One that does not answer has no flags, and a value that it does not report has no row.
export function upsModel(ups) {
  const states = ups.flags.map((flag) => UPS_STATES[flag]).filter(Boolean);
  const rows = [
    ["Battery", ups.charge, "%"],
    ["Battery lasts", ups.minutes, "minutes"],
    ["Load", ups.load, "%"],
  ];
  return {
    alarm: ups.flags.length === 0 || ups.flags.some((flag) => UPS_ALARMS.includes(flag)),
    state: ups.flags.length === 0 ? "No answer" : states.join(", ") || ups.flags.join(" "),
    rows: rows
      .filter(([, value]) => Number.isFinite(value))
      .map(([name, value, unit]) => [name, `${value} ${unit}`]),
  };
}

export const PLOT = {width: 480, height: 200, left: 44, right: 8, top: 10, bottom: 24};

// The lines of one chart. The NAS sends the values in tenths. A line keeps its place, and so its color, when only the
// values change, because the NAS sorts them by name.
export function chartModel(chart, report) {
  const about = CHARTS[chart?.id];
  if (!about) return null;
  const lines = (chart.series || []).slice(0, 8).map((series, index) => {
    const points = series.points.map(([time, value]) => [time, value / 10]);
    const values = points.map(([, value]) => value);
    return {
      color: index + 1,
      name: series.name || about.line || "Unnamed",
      points,
      last: values.at(-1),
      lowest: Math.min(...values),
      highest: Math.max(...values),
    };
  });
  const percent = about.unit === "%";
  const low = percent ? 0 : Math.floor(Math.min(...lines.map((line) => line.lowest)) / 10) * 10;
  const top = Math.ceil(Math.max(...lines.map((line) => line.highest)) / 10) * 10;
  // An overloaded UPS reports more than 100 %.
  const high = percent ? Math.max(100, top) : top;
  return {
    ...about,
    id: chart.id,
    lines,
    start: report.start,
    end: report.end,
    step: report.step,
    low,
    // One temperature at a multiple of ten would leave no height.
    high: high > low ? high : low + 10,
  };
}

export function xOf(model, time) {
  const width = PLOT.width - PLOT.left - PLOT.right;
  return PLOT.left + ((time - model.start) / (model.end - model.start)) * width;
}

export function yOf(model, value) {
  const height = PLOT.height - PLOT.top - PLOT.bottom;
  return PLOT.top + (1 - (value - model.low) / (model.high - model.low)) * height;
}

// A time without a measurement breaks the line. A single point gets a short line,
// because an empty one is not drawn.
export function linePath(model, points) {
  let path = "";
  let before = -Infinity;
  points.forEach(([time, value], index) => {
    const x = xOf(model, time).toFixed(1);
    const y = yOf(model, value).toFixed(1);
    const joined = time - before <= model.step * 1.5;
    const next = points[index + 1];
    path += `${joined ? "L" : "M"}${x} ${y}`;
    if (!joined && !(next && next[0] - time <= model.step * 1.5)) path += "h1";
    before = time;
  });
  return path;
}

export function valueTicks(model) {
  return [0, 0.25, 0.5, 0.75, 1].map((part) => model.low + part * (model.high - model.low));
}

export function timeTicks(model) {
  return [1, 3, 5].map((part) => model.start + ((model.end - model.start) * part) / 6);
}

export function timeText(model, time, exact = false) {
  const date = new Date(time * 1000);
  const clock = {hour: "2-digit", minute: "2-digit"};
  const day = {day: "numeric", month: "short"};
  if (exact) return date.toLocaleString(undefined, {...day, ...clock});
  return model.end - model.start > 24 * 3600
    ? date.toLocaleDateString(undefined, day)
    : date.toLocaleTimeString(undefined, clock);
}

// The step of the chart nearest to a place, from 0 at its left edge to 1 at its right.
export function timeAt(model, x) {
  const width = PLOT.width - PLOT.left - PLOT.right;
  const part = Math.min(1, Math.max(0, (x * PLOT.width - PLOT.left) / width));
  return model.start + Math.round((part * (model.end - model.start)) / model.step) * model.step;
}

export function valueAt(line, time) {
  return line.points.find(([at]) => at === time)?.[1];
}

export function valueText(model, value) {
  return Number.isFinite(value) ? `${value} ${model.unit}` : "–";
}
