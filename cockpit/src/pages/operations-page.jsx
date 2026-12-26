import React, {useState} from "react";
import {Button, Card, CardBody, CardHeader, CardTitle, Title} from "@patternfly/react-core";
import {api} from "../api.js";
import {OutputBlock} from "../components/output-block.jsx";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {pretty} from "../lib/format.js";
import {activeOperations, visibleOperations} from "../view-model.js";

async function download(action) {
  const {name, content} = await api([action]);
  const bytes = Uint8Array.from(atob(content), (character) => character.charCodeAt(0));
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([bytes], {type: "application/octet-stream"}));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
}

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
          <CardTitle>Password database</CardTitle>
        </CardHeader>
        <CardBody>
          <p>
            The KeePassXC database holds the only copy of every secret of the NAS, also of the key
            that opens the pool. Keep a copy outside the NAS. It stays encrypted with its password.
          </p>
          <Button
            variant="secondary"
            onClick={() =>
              mutate(() => download("database-copy"), {
                notice: "The copy is in your downloads.",
              }).catch(() => {})
            }
            isDisabled={busy}
          >
            Download a copy
          </Button>
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Certificate of the NAS</CardTitle>
        </CardHeader>
        <CardBody>
          <p>
            Install this CA certificate on every device that opens the NAS, so that its browser
            recognizes the NAS and does not warn. The certificate is not secret, but bring it to the
            device in a way that nobody can change it.
          </p>
          <Button
            variant="secondary"
            onClick={() =>
              mutate(() => download("ca-certificate"), {
                notice: "The certificate is in your downloads.",
              }).catch(() => {})
            }
            isDisabled={busy}
          >
            Download the certificate
          </Button>
        </CardBody>
      </Card>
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
