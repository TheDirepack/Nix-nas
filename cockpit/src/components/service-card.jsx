import React from "react";
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  FormSelect,
  FormSelectOption,
} from "@patternfly/react-core";
import {
  managedServiceFacts,
  managedServiceProblems,
  managedServiceRuntimeText,
  managedServiceUpdate,
  mib,
  modeLabel,
} from "../view-model.js";
import {StatusLabel} from "./status-label.jsx";

function UpdateOffer({update, onUpdate, disabled}) {
  const offer = (label, changes, major) =>
    changes.length ? (
      <>
        <ul>
          {changes.map((change) => (
            <li key={change}>{change}</li>
          ))}
        </ul>
        {update.refused ? null : (
          <Button
            variant="secondary"
            isDisabled={disabled}
            onClick={() => onUpdate({major, changes, sources: update.sources})}
          >
            {label}
          </Button>
        )}
      </>
    ) : null;
  return (
    <div className="nas-field">
      <span>Update available</span>
      {update.failed ? <p>The automatic update to these versions did not work.</p> : null}
      {offer("Update", update.compatible, false)}
      {offer("Update to the new major version", update.major, true)}
      {update.refused ? <p>{update.refused}</p> : null}
    </div>
  );
}

export function ServiceCard({service, onMode, onUpdate, disabled}) {
  const update = managedServiceUpdate(service);
  const modes = Array.isArray(service.allowedModes) ? service.allowedModes : ["off", "always"];
  return (
    <Card isCompact>
      <CardHeader>
        <CardTitle>{service.label || service.id}</CardTitle>
      </CardHeader>
      <CardBody>
        <p>{service.description || service.id}</p>
        <DescriptionList isHorizontal isCompact>
          {managedServiceFacts(service).map(({term, level, text}) => (
            <DescriptionListGroup key={term}>
              <DescriptionListTerm>{term}</DescriptionListTerm>
              <DescriptionListDescription>
                <StatusLabel level={level}>{text}</StatusLabel>
              </DescriptionListDescription>
            </DescriptionListGroup>
          ))}
        </DescriptionList>
        {managedServiceProblems(service).map((problem, index) => (
          <p key={`${index}-${problem}`}>{problem}</p>
        ))}
        <p className="nas-muted">{managedServiceRuntimeText(service)}</p>
        {update ? <UpdateOffer update={update} onUpdate={onUpdate} disabled={disabled} /> : null}
        {service.managed === false ? (
          <p className="nas-muted">
            This entry is visible to V2 for dependencies/routes; its native lifecycle is
            platform-owned.
          </p>
        ) : (
          <div className="nas-field">
            <span>Lifecycle mode</span>
            <FormSelect
              aria-label={`${service.label || service.id} runtime policy`}
              value={service.requestedMode || "off"}
              isDisabled={disabled}
              onChange={(_event, value) => onMode(service.id, value)}
            >
              {modes.map((mode) => (
                <FormSelectOption key={mode} value={mode} label={modeLabel(service, mode)} />
              ))}
            </FormSelect>
          </div>
        )}
        {Array.isArray(service.units) && service.units.length ? (
          <div className="nas-unit-list">
            {service.units.map((unit) => (
              <div key={unit.unit}>
                <code>{unit.unit}</code> ·{" "}
                {unit.activeState || (unit.active ? "active" : "inactive")} ·{" "}
                {mib(unit.memoryBytes)} MiB
              </div>
            ))}
          </div>
        ) : null}
      </CardBody>
    </Card>
  );
}
