import React, {useState} from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Spinner,
  Title,
} from "@patternfly/react-core";
import {api, apiInput} from "../api.js";
import {OutputBlock} from "../components/output-block.jsx";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {pretty} from "../lib/format.js";
import {failedUpdates, revisionModel, updateApplyModel} from "../view-model.js";

const READ_ONLY = ["status", "diff", "log"];
const UPDATE_OPS = [
  {
    operation: "preview",
    label: "Validate candidate",
  },
  {
    operation: "sync",
    label: "Fetch approved update",
  },
  {
    operation: "apply",
    label: "Apply validated candidate",
  },
];

const APPLY_WARNING =
  "The NAS switches to the validated candidate and restarts its services. If a health check fails, it returns to the current system by itself. Without nas.update.externalProbeCommand you confirm on this page within 15 minutes that you reach the new system. The database of Authentik returns too. If the new version changed another database, restore that one from the last backup.";

export function SourcePage({data, mutate, busy}) {
  const revision = revisionModel(data?.update || {});
  const applyModel = updateApplyModel(data?.update || {});
  const update = data?.update || {};
  const manualRecovery = update.manualRecovery;
  const operations = data?.operations || {};
  const applianceBusy = Array.isArray(operations.busyClasses)
    ? operations.busyClasses.includes("appliance") || operations.busyClasses.includes("update")
    : false;
  const [result, setResult] = useState(null);
  const {ask, dialog} = useConfirm(busy);
  const run = async (command, operation, options) =>
    setResult(await mutate(() => apiInput([command], {operation}), options));
  // The shared mutation hook reports the error of an action without a dialog.
  const quietly = (action) => action.catch(() => {});
  const runSource = (operation) => quietly(run("source-control", operation));
  const runUpdate = ({operation, label}) =>
    run("update-control", operation, {
      notice: `Started: ${label}. This page reports a failure; details are in the system logs.`,
    });
  const failed = failedUpdates(data || {});
  return (
    <>
      <Title headingLevel="h2">Source & updates</Title>
      <Card>
        <CardBody>
          {revision.kind === "error" ? (
            <Alert variant="danger" isInline title={revision.error} />
          ) : (
            <DescriptionList isHorizontal>
              <DescriptionListGroup>
                <DescriptionListTerm>Revision</DescriptionListTerm>
                <DescriptionListDescription>{revision.revision}</DescriptionListDescription>
              </DescriptionListGroup>
              <DescriptionListGroup>
                <DescriptionListTerm>Branch</DescriptionListTerm>
                <DescriptionListDescription>{revision.branch}</DescriptionListDescription>
              </DescriptionListGroup>
              <DescriptionListGroup>
                <DescriptionListTerm>Upstream</DescriptionListTerm>
                <DescriptionListDescription>{revision.upstream}</DescriptionListDescription>
              </DescriptionListGroup>
              <DescriptionListGroup>
                <DescriptionListTerm>State</DescriptionListTerm>
                <DescriptionListDescription>
                  {revision.divergence}; checkout {revision.checkout}
                </DescriptionListDescription>
              </DescriptionListGroup>
              <DescriptionListGroup>
                <DescriptionListTerm>Last check for updates</DescriptionListTerm>
                <DescriptionListDescription>{revision.checked}</DescriptionListDescription>
              </DescriptionListGroup>
              {update.currentSystem ? (
                <DescriptionListGroup>
                  <DescriptionListTerm>Current system</DescriptionListTerm>
                  <DescriptionListDescription>{update.currentSystem}</DescriptionListDescription>
                </DescriptionListGroup>
              ) : null}
            </DescriptionList>
          )}
          {manualRecovery?.status === "manual-recovery-required" && !applianceBusy ? (
            <Alert variant="danger" isInline title="Manual recovery required">
              <p>{manualRecovery.reason || "Automatic rollback was incomplete."}</p>
              <p>
                Candidate: {manualRecovery.candidateCommit || "unknown"} · System:{" "}
                {manualRecovery.oldSystem || "unknown"}
              </p>
              {manualRecovery.stateSnapshot ? (
                <p>State snapshot: {manualRecovery.stateSnapshot}</p>
              ) : null}
            </Alert>
          ) : null}
          {failed.length && !applianceBusy ? (
            <Alert variant="danger" isInline title="The last update operation failed">
              Inspect {failed.join(", ")} in the system logs.
            </Alert>
          ) : null}
          {update.waitsForAnswer ? (
            <Alert variant="warning" isInline title="Does the new version work?">
              <p>
                You reached this page over the network, so the new system answers. Without your
                confirmation by {new Date(update.waitsForAnswer).toLocaleTimeString()} the previous
                system returns.
              </p>
              <Button
                isDisabled={busy}
                onClick={() =>
                  quietly(
                    mutate(() => api(["update-keep"]), {
                      notice: "The update continues with the new version.",
                    }),
                  )
                }
              >
                Keep the new version
              </Button>
            </Alert>
          ) : applianceBusy ? (
            <Alert variant="info" isInline title="Update in progress">
              nas-update is running. Progress, health checks, and journal are available in system
              logs.
              {busy ? <Spinner size="sm" aria-label="Update in progress" /> : null}
            </Alert>
          ) : null}
          {update.authorVerified === false ? (
            <Alert variant="warning" isInline title="The author of updates is not verified">
              Everyone who can push to the upstream branch can change this NAS. Set
              nas.update.allowedSigners in the NixOS configuration.
            </Alert>
          ) : null}
          <Title headingLevel="h3">Inspection (read-only)</Title>
          <p>These operations never mutate source or system state.</p>
          <div className="nas-actions nas-actions--wrap">
            {READ_ONLY.map((operation) => (
              <Button
                key={operation}
                variant="secondary"
                isDisabled={busy}
                onClick={() => runSource(operation)}
              >
                {operation}
              </Button>
            ))}
          </div>
          <Title headingLevel="h3">Guarded deployment via nas-update</Title>
          <p>
            nas-update prepares the new system, captures the settings of applications, CopyParty and
            the network, checks the result and returns to the current system if a check fails.
          </p>
          {applyModel.available ? null : (
            <Alert variant="warning" isInline title="Applying updates is unavailable">
              {applyModel.reasons.map((reason) => (
                <p key={reason}>{reason}</p>
              ))}
            </Alert>
          )}
          <div className="nas-actions nas-actions--wrap">
            {UPDATE_OPS.map(({operation, label}) => (
              <Button
                key={operation}
                variant={operation === "apply" ? "primary" : "secondary"}
                isDisabled={
                  busy || applianceBusy || (operation === "apply" && !applyModel.available)
                }
                onClick={() =>
                  operation === "apply"
                    ? ask({
                        title: "Confirm Apply validated candidate",
                        text: APPLY_WARNING,
                        action: () => runUpdate({operation, label}),
                      })
                    : quietly(runUpdate({operation, label}))
                }
              >
                {label}
              </Button>
            ))}
          </div>
          {dialog}
        </CardBody>
      </Card>
      {result ? (
        <Card>
          <CardBody>
            <CardTitle>Last result</CardTitle>
            <OutputBlock>{pretty(result)}</OutputBlock>
          </CardBody>
        </Card>
      ) : null}
    </>
  );
}
