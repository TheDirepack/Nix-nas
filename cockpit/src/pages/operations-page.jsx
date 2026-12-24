import React, {useState} from "react";
import {Button, Card, CardBody, CardHeader, CardTitle, Title} from "@patternfly/react-core";
import {api} from "../api.js";
import {OutputBlock} from "../components/output-block.jsx";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {pretty} from "../lib/format.js";
import {activeOperations, visibleOperations} from "../view-model.js";

export function OperationsPage({data, mutate, busy}) {
  const operations = visibleOperations(data || {});
  const active = activeOperations(data || {});
  const {ask, dialog} = useConfirm(busy);
  const [lastResult, setLastResult] = useState(null);
  const run = async (id, label) => {
    const restart = id === "protected-restart";
    setLastResult(
      await mutate(
        () => api(["action", id]),
        restart ? {} : {notice: `Started: ${label}. A failure appears on the Overview page.`},
      ),
    );
  };
  return (
    <>
      <Title headingLevel="h2">Operations</Title>
      <div className="nas-actions nas-actions--wrap">
        {operations.map(([id, label]) => (
          <Button
            key={id}
            variant="secondary"
            onClick={() =>
              ask({
                title: "Confirm maintenance action",
                text: (
                  <>
                    Run <strong>{label}</strong>? This action can change appliance state.
                  </>
                ),
                action: () => run(id, label),
              })
            }
            isDisabled={busy}
          >
            {label}
          </Button>
        ))}
      </div>
      {dialog}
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
