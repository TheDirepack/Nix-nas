import React, {useEffect, useMemo, useState} from "react";
import {Alert, Button, SearchInput, Spinner, Title} from "@patternfly/react-core";
import {api} from "../api.js";
import {changeRows, matchingRows} from "../changes-model.js";
import {StatusLabel} from "../components/status-label.jsx";
import {message} from "../lib/format.js";

const SHOWN = 200;

export function ChangesPage({busy}) {
  const [log, setLog] = useState(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState("");
  const [attempt, setAttempt] = useState(0);

  // Also after each operation of this page.
  useEffect(() => {
    if (busy) return undefined;
    let current = true;
    api(["audit"]).then(
      (result) => {
        if (!current) return;
        setLog(result);
        setError("");
      },
      (reason) => {
        if (current) setError(message(reason));
      },
    );
    return () => {
      current = false;
    };
  }, [busy, attempt]);

  const rows = useMemo(() => matchingRows(changeRows(log || {}), filter), [log, filter]);
  if (!log && !error) return <Spinner size="xl" aria-label="Loading changes" />;
  return (
    <>
      <Title headingLevel="h2">Changes</Title>
      <p>
        Who changed the NAS, and when. Every sign-in and its address is in{" "}
        <a href="/identity/if/admin/#/events/log" target="_top">
          the events of Authentik
        </a>
        .
      </p>
      {error ? (
        <Alert variant="danger" isInline title="Unable to read the changes">
          <p>{error}</p>
          <Button
            variant="secondary"
            onClick={() => {
              setError("");
              setAttempt((current) => current + 1);
            }}
          >
            Try again
          </Button>
        </Alert>
      ) : null}
      {log?.authentik?.error ? (
        <Alert variant="warning" isInline title="The changes in Authentik are missing">
          {log.authentik.error}
        </Alert>
      ) : null}
      {log?.damaged ? (
        <Alert variant="warning" isInline title={`${log.damaged} damaged lines are left out`} />
      ) : null}
      {log ? (
        <>
          <SearchInput
            aria-label="Search the changes"
            placeholder="Search for a person, an application or an action"
            value={filter}
            onChange={(_event, value) => setFilter(value)}
            onClear={() => setFilter("")}
          />
          <table className="nas-changes">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Who</th>
                <th scope="col">Change</th>
                <th scope="col">Result</th>
              </tr>
            </thead>
            <tbody>
              {rows.slice(0, SHOWN).map((row) => (
                <tr key={row.key}>
                  <td>{new Date(row.time).toLocaleString()}</td>
                  <td>{row.who}</td>
                  <td>
                    {row.what}
                    {row.target ? <div className="nas-muted">{row.target}</div> : null}
                  </td>
                  <td>
                    <StatusLabel level={row.outcome[0]}>{row.outcome[1]}</StatusLabel>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 ? <p>No change was found.</p> : null}
          {rows.length > SHOWN ? (
            <p>
              The newest {SHOWN} of {rows.length} changes are shown.
            </p>
          ) : null}
        </>
      ) : null}
    </>
  );
}
