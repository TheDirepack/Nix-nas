import React, {useState} from "react";
import {Button, Card, CardBody, CardHeader, CardTitle, Title} from "@patternfly/react-core";
import {api} from "../api.js";
import {ConfirmDialog} from "../components/confirm-dialog.jsx";
import {OutputBlock} from "../components/output-block.jsx";
import {message, pretty} from "../lib/format.js";
import {activeOperations, visibleOperations} from "../view-model.js";

export function OperationsPage({data, mutate, busy}) {
  const operations = visibleOperations(data || {});
  const active = activeOperations(data || {});
  const [pending, setPending] = useState(null);
  const [error, setError] = useState("");
  const [lastResult, setLastResult] = useState(null);
  const ask = (operation) => {
    setError("");
    setPending(operation);
  };
  const run = async ({id, label}) => {
    setError("");
    try {
      const restart = id === "protected-restart";
      const result = await mutate(
        () => api(["action", id]),
        restart ? {} : {notice: `Started: ${label}. A failure appears on the Overview page.`},
      );
      setPending(null);
      setLastResult(result);
    } catch (reason) {
      setError(message(reason));
    }
  };
  return (
    <>
      <Title headingLevel="h2">Operations</Title>
      <div className="nas-actions nas-actions--wrap">
        {operations.map(([id, label]) => (
          <Button key={id} variant="secondary" onClick={() => ask({id, label})} isDisabled={busy}>
            {label}
          </Button>
        ))}
      </div>
      {pending ? (
        <ConfirmDialog
          title="Confirm maintenance action"
          error={error}
          busy={busy}
          onConfirm={() => run(pending)}
          onCancel={() => setPending(null)}
        >
          <p>
            Run <strong>{pending.label}</strong>? This action can change appliance state.
          </p>
        </ConfirmDialog>
      ) : null}
      <Card>
        <CardHeader>
          <CardTitle>Operation coordinator</CardTitle>
        </CardHeader>
        <CardBody>
          {data?.operations?.error ? <p>{data.operations.error}</p> : null}
          <p>{active.length ? `Running: ${active.join(", ")}` : "No privileged operation runs."}</p>
        </CardBody>
      </Card>
      {lastResult ? (
        <Card>
          <CardBody>
            <OutputBlock>{pretty(lastResult)}</OutputBlock>
          </CardBody>
        </Card>
      ) : null}
    </>
  );
}
