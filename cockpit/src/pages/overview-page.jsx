import React from "react";
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Gallery,
  GalleryItem,
} from "@patternfly/react-core";
import {StatusLabel} from "../components/status-label.jsx";
import {OutputBlock} from "../components/output-block.jsx";
import {backupRows, healthAreas, setupModel, managedServiceRows} from "../view-model.js";

export function OverviewPage({data, refresh, busy}) {
  const setup = setupModel(data || {});
  const services = managedServiceRows(data || {});
  const running = services.filter((service) => service.running).length;
  const zfsHealthy = data?.zfs?.healthy === true;
  const backup = backupRows(data || {});
  const cards = [
    {
      title: "Health",
      body: (
        <>
          {healthAreas(data || {}).map((area) => (
            <p key={area.id}>
              {area.label}: <StatusLabel level={area.level}>{area.text}</StatusLabel>
              {area.summary ? (
                <>
                  <br />
                  <small>{area.summary}</small>
                </>
              ) : null}
            </p>
          ))}
        </>
      ),
    },
    {
      title: "Appliance",
      body: (
        <>
          <p>
            <strong>{data?.host || "NAS"}</strong>
          </p>
          <p>
            Protected services:{" "}
            <StatusLabel ok={data?.protectedReady === true}>
              {data?.protectedReady ? "ready" : "locked"}
            </StatusLabel>
          </p>
          <p>
            First start: <StatusLabel ok={setup.complete}>{setup.status}</StatusLabel>
          </p>
        </>
      ),
    },
    {
      title: "Managed Services V2",
      body: (
        <>
          <p>{services.length} services in the current authority.</p>
          <p>{running} native owner units currently active.</p>
          <Button variant="secondary" onClick={refresh} isDisabled={busy}>
            Refresh
          </Button>
        </>
      ),
    },
    {
      title: "ZFS",
      body: (
        <>
          <p>
            <StatusLabel ok={zfsHealthy}>
              {data?.zfs?.stateLabel || "Status unavailable"}
            </StatusLabel>
          </p>
          <OutputBlock>{data?.zfs?.summary || "Unavailable"}</OutputBlock>
          <OutputBlock>{data?.zfs?.dataset || ""}</OutputBlock>
        </>
      ),
    },
    {
      title: "Backup",
      body: (
        <>
          {backup.map((row) => (
            <p key={row.id}>
              {row.label}: <StatusLabel ok={row.state === "ok"}>{row.summary}</StatusLabel>
              {row.detail ? (
                <>
                  <br />
                  <small>{row.detail}</small>
                </>
              ) : null}
            </p>
          ))}
        </>
      ),
    },
    {
      title: "Failures",
      body: !Array.isArray(data?.failedUnits) ? (
        <p>Failed-unit status unavailable. Refresh to retry.</p>
      ) : Array.isArray(data?.failedUnits) && data.failedUnits.length ? (
        <OutputBlock>
          {data.failedUnits.map((unit, index) => (
            <React.Fragment key={`${index}-${String(unit)}`}>
              <span>{unit}</span>
              {index < data.failedUnits.length - 1 ? "\n" : null}
            </React.Fragment>
          ))}
        </OutputBlock>
      ) : (
        <p>No failed units reported.</p>
      ),
    },
  ];
  return (
    <Gallery hasGutter minWidths={{default: "100%", sm: "320px"}}>
      {cards.map((card) => (
        <GalleryItem key={card.title}>
          <Card>
            <CardHeader>
              <CardTitle>{card.title}</CardTitle>
            </CardHeader>
            <CardBody>{card.body}</CardBody>
          </Card>
        </GalleryItem>
      ))}
    </Gallery>
  );
}
