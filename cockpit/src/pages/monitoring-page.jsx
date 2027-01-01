import React, {useMemo, useState} from "react";
import {
  Alert,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Label,
  Spinner,
  Title,
  ToggleGroup,
  ToggleGroupItem,
} from "@patternfly/react-core";
import {apiInput} from "../api.js";
import {LineChart} from "../components/line-chart.jsx";
import {usePoll} from "../hooks/use-poll.js";
import {chartModel, SPANS, upsModel} from "../metrics-model.js";

const REFRESH_MS = 60_000;

function Problems({problems}) {
  if (problems.length === 0) return <p>No alert is open.</p>;
  return problems.map((problem) => (
    <Alert
      key={problem.title + problem.text}
      variant={problem.critical ? "danger" : "warning"}
      isInline
      title={problem.title}
    >
      <p>{problem.text}</p>
      <p>Since {new Date(problem.since * 1000).toLocaleString()}.</p>
    </Alert>
  ));
}

function Ups({ups}) {
  const {alarm, state, rows} = upsModel(ups);
  return (
    <Card className="nas-section">
      <CardHeader>
        <CardTitle component="h3">UPS</CardTitle>
      </CardHeader>
      <CardBody>
        <DescriptionList isHorizontal isCompact>
          <DescriptionListGroup>
            <DescriptionListTerm>State</DescriptionListTerm>
            <DescriptionListDescription>
              <Label status={alarm ? "warning" : "success"}>{state}</Label>
            </DescriptionListDescription>
          </DescriptionListGroup>
          {[...rows, ["Read", new Date(ups.read * 1000).toLocaleString()]].map(([name, value]) => (
            <DescriptionListGroup key={name}>
              <DescriptionListTerm>{name}</DescriptionListTerm>
              <DescriptionListDescription>{value}</DescriptionListDescription>
            </DescriptionListGroup>
          ))}
        </DescriptionList>
      </CardBody>
    </Card>
  );
}

function Chart({model}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle component="h3">{model.title}</CardTitle>
      </CardHeader>
      <CardBody>
        {model.lines.length === 0 ? <p>{model.empty}</p> : null}
        {model.lines.length > 0 ? <LineChart model={model} /> : null}
        {model.note ? <p className="nas-muted">{model.note}</p> : null}
      </CardBody>
    </Card>
  );
}

export function MonitoringPage() {
  const [span, setSpan] = useState("24h");
  const load = useMemo(() => () => apiInput(["metrics"], {operation: span}), [span]);
  const {data: report, error} = usePoll(load, REFRESH_MS);
  const length = SPANS.find(([id]) => id === span)[2];
  const waiting = report?.available && report.end - report.start !== length;
  const models = (report?.charts || []).map((chart) => chartModel(chart, report)).filter(Boolean);
  return (
    <>
      <Title headingLevel="h2">Monitoring</Title>
      {report?.available ? <Problems problems={report.problems} /> : null}
      {report?.ups ? <Ups ups={report.ups} /> : null}
      <ToggleGroup aria-label="Time span" className="nas-section">
        {SPANS.map(([id, label]) => (
          <ToggleGroupItem
            key={id}
            text={label}
            buttonId={`nas-span-${id}`}
            isSelected={span === id}
            onChange={() => setSpan(id)}
          />
        ))}
      </ToggleGroup>
      {error ? (
        <Alert variant="danger" isInline title="Unable to read the measurements">
          {error}
        </Alert>
      ) : null}
      {!report && !error ? <Spinner size="xl" aria-label="Loading measurements" /> : null}
      {report && !report.available ? (
        <p>This NAS keeps no measurements. The option nas.observability.enable turns them on.</p>
      ) : null}
      <div className={waiting ? "nas-charts nas-charts--waiting" : "nas-charts"}>
        {models.map((model) => (
          <Chart key={model.id} model={model} />
        ))}
      </div>
    </>
  );
}
