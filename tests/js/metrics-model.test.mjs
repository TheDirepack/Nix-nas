import test from "node:test";
import assert from "node:assert/strict";
import {
  chartModel,
  linePath,
  timeAt,
  upsModel,
  valueAt,
  valueText,
  valueTicks,
  xOf,
  yOf,
} from "../../cockpit/src/metrics-model.js";

const report = {start: 0, end: 1000, step: 100};
const chart = (id, ...series) =>
  chartModel(
    {
      id,
      series: series.map(([name, ...points]) => ({
        name,
        points: points.map(([time, value]) => [time, value * 10]),
      })),
    },
    report,
  );

test("percentages use the whole scale and temperatures the measured one", () => {
  const cpu = chart("cpu", ["", [0, 5], [100, 9.5]]);
  assert.deepEqual([cpu.low, cpu.high, cpu.lines[0].name], [0, 100, "Busy"]);
  assert.deepEqual([yOf(cpu, 100), yOf(cpu, 0)], [10, 176]);
  assert.deepEqual([cpu.lines[0].last, cpu.lines[0].lowest, cpu.lines[0].highest], [9.5, 5, 9.5]);
  const warm = chart("temperature", ["sda", [0, 34]], ["sdb", [0, 41]]);
  assert.deepEqual([warm.low, warm.high], [30, 50]);
  const flat = chart("temperature", ["sda", [0, 40]]);
  assert.deepEqual([flat.low, flat.high, valueTicks(flat).at(-1)], [40, 50, 50]);
  assert.deepEqual(chart("temperature").lines, []);
  assert.equal(chart("unknown"), null);
  assert.deepEqual(
    [chart("ups", ["Load", [0, 30]]).high, chart("ups", ["Load", [0, 112]]).high],
    [100, 120],
  );
});

test("the UPS shows its state and only the values that it knows", () => {
  const ups = (flags, values) => upsModel({flags, ...values});
  assert.deepEqual(ups(["OL", "CHRG"], {charge: 90, load: 0, minutes: 30}), {
    alarm: false,
    state: "On mains power, Charging",
    rows: [
      ["Battery", "90 %"],
      ["Battery lasts", "30 minutes"],
      ["Load", "0 %"],
    ],
  });
  assert.deepEqual(ups(["OB", "DISCHRG"]), {alarm: true, state: "On battery", rows: []});
  assert.deepEqual([ups([]).alarm, ups([]).state], [true, "No answer"]);
  assert.equal(ups(["TEST"]).state, "TEST");
});

test("a time without a measurement breaks the line", () => {
  const cpu = chart("cpu", ["", [0, 0], [100, 0], [500, 0], [900, 0], [1000, 0]]);
  const path = linePath(cpu, cpu.lines[0].points);
  assert.deepEqual(path.replace(/[\d. ]+/g, ""), "MLMhML");
  assert.doesNotMatch(path, /NaN|Infinity/);
});

test("the pointer finds the nearest step inside the chart", () => {
  const cpu = chart("cpu", ["", [200, 12]]);
  assert.equal(timeAt(cpu, (xOf(cpu, 200) + 3) / 480), 200);
  assert.equal(timeAt(cpu, 0), 0);
  assert.equal(timeAt(cpu, 1), 1000);
  assert.equal(valueText(cpu, valueAt(cpu.lines[0], 200)), "12 %");
  assert.equal(valueText(cpu, valueAt(cpu.lines[0], 300)), "–");
});
