import React from "react";
import {Button, Card, CardBody, CardHeader, CardTitle, Title} from "@patternfly/react-core";
import {api} from "../api.js";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {activeOperations, backupVerifiable, visibleOperations} from "../view-model.js";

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
  const backupUnavailable = !backupVerifiable(data || {});
  const active = activeOperations(data || {});
  const {ask, dialog} = useConfirm(busy);
  const run = (id, label) =>
    mutate(
      () => api(["action", id]),
      id === "protected-restart"
        ? {}
        : {notice: `Started: ${label}. A failure appears on the Overview page.`},
    );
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
                text:
                  id === "protected-restart" ? (
                    <>
                      Run <strong>{label}</strong>? It ends the sessions of everyone, also yours.
                      Files and applications stop until the services are back.
                    </>
                  ) : (
                    <>
                      Run <strong>{label}</strong>? This action can change appliance state.
                    </>
                  ),
                action: () => run(id, label),
              })
            }
            isDisabled={busy || (id === "nas-backup-restore-verify" && backupUnavailable)}
          >
            {label}
          </Button>
        ))}
      </div>
      {backupUnavailable && operations.some(([id]) => id === "nas-backup-restore-verify") && (
        <p>Choose a repository and run a successful backup in Hangar before verifying a restore.</p>
      )}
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
    </>
  );
}
