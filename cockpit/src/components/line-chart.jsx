import React, {useState} from "react";
import {
  linePath,
  PLOT,
  timeAt,
  timeText,
  timeTicks,
  valueAt,
  valueText,
  valueTicks,
  xOf,
  yOf,
} from "../metrics-model.js";

const KEYS = {ArrowLeft: -1, ArrowRight: 1};

// The table names the lines and holds their values, so nothing depends on a color
// or on a pointer.
export function LineChart({model}) {
  const [picked, setPicked] = useState(null);
  // The chart moves on with each refresh and can leave the picked time behind.
  const time = picked >= model.start && picked <= model.end ? picked : null;
  const move = (event) => {
    const box = event.currentTarget.getBoundingClientRect();
    setPicked(timeAt(model, (event.clientX - box.left) / box.width));
  };
  const press = (event) => {
    if (event.key === "Escape") setPicked(null);
    if (!KEYS[event.key]) return;
    event.preventDefault();
    const next = time === null ? model.end : time + KEYS[event.key] * model.step;
    setPicked(Math.min(model.end, Math.max(model.start, next)));
  };
  return (
    <>
      <svg
        className="nas-chart"
        viewBox={`0 0 ${PLOT.width} ${PLOT.height}`}
        role="img"
        aria-label={`${model.title}. The arrow keys show the values of one time in the table below.`}
        tabIndex={0}
        onPointerMove={move}
        onPointerDown={move}
        onPointerLeave={() => setPicked(null)}
        onBlur={() => setPicked(null)}
        onKeyDown={press}
      >
        {valueTicks(model).map((value) => (
          <g key={value}>
            <line
              className="nas-chart-grid"
              x1={PLOT.left}
              x2={PLOT.width - PLOT.right}
              y1={yOf(model, value)}
              y2={yOf(model, value)}
            />
            <text x={PLOT.left - 6} y={yOf(model, value) + 4} textAnchor="end">
              {Math.round(value * 10) / 10}
            </text>
          </g>
        ))}
        {timeTicks(model).map((at) => (
          <text key={at} x={xOf(model, at)} y={PLOT.height - 6} textAnchor="middle">
            {timeText(model, at)}
          </text>
        ))}
        {time === null ? null : (
          <line
            className="nas-chart-picked"
            x1={xOf(model, time)}
            x2={xOf(model, time)}
            y1={PLOT.top}
            y2={PLOT.height - PLOT.bottom}
          />
        )}
        {model.lines.map((line) => (
          <path
            key={line.name}
            className={`nas-chart-line nas-series-${line.color}`}
            d={linePath(model, line.points)}
          />
        ))}
      </svg>
      <table className="nas-chart-values">
        <thead>
          <tr>
            <th scope="col">Values in {model.unit}</th>
            <th scope="col">{time === null ? "Last" : timeText(model, time, true)}</th>
            <th scope="col">Lowest</th>
            <th scope="col">Highest</th>
          </tr>
        </thead>
        <tbody>
          {model.lines.map((line) => (
            <tr key={line.name}>
              <th scope="row">
                <svg className="nas-chart-key" viewBox="0 0 16 4" aria-hidden="true">
                  <path className={`nas-chart-line nas-series-${line.color}`} d="M1 2H15" />
                </svg>
                {line.name}
              </th>
              <td>{valueText(model, time === null ? line.last : valueAt(line, time))}</td>
              <td>{valueText(model, line.lowest)}</td>
              <td>{valueText(model, line.highest)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
