import React, {useCallback, useEffect, useState} from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Spinner,
  Title,
} from "@patternfly/react-core";
import {MODES, agentAddress, newAgent, openCalls, withAgent} from "../agents-model.js";
import {answerAgent, api, setAgents} from "../api.js";
import {AgentDialog} from "../components/agent-dialog.jsx";
import {StatusLabel} from "../components/status-label.jsx";
import {message} from "../lib/format.js";

const REFRESH_MS = 10_000;

function WaitingCall({call, busy, answer}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {call.agent} wants to: {call.title}
          {call.target ? ` (${call.target})` : ""}
        </CardTitle>
      </CardHeader>
      <CardBody>
        <p>
          It works for {call.person}. The question ends at{" "}
          {new Date(call.expires * 1000).toLocaleTimeString()}.
        </p>
        <ul>
          {call.reasons.map((reason) => (
            <li key={reason}>{reason}</li>
          ))}
        </ul>
        <details>
          <summary>Everything that it sent</summary>
          <pre className="nas-pre" tabIndex={0}>
            {call.arguments}
          </pre>
        </details>
        <div className="nas-actions nas-actions--wrap">
          <Button isDisabled={busy} onClick={() => answer(call, true)}>
            Allow once
          </Button>
          <Button variant="secondary" isDisabled={busy} onClick={() => answer(call, false)}>
            Refuse
          </Button>
        </div>
      </CardBody>
    </Card>
  );
}

export function AgentsPage({mutate, busy}) {
  const [view, setView] = useState(null);
  const [error, setError] = useState("");
  const [edited, setEdited] = useState(null);

  const load = useCallback(async () => {
    try {
      setView(await api(["agents"]));
      setError("");
    } catch (reason) {
      setError(message(reason));
    }
  }, []);
  useEffect(() => {
    load();
    const timer = window.setInterval(load, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const run = async (operation, notice) => {
    try {
      await mutate(operation, {notice});
    } finally {
      await load();
    }
  };
  // The page reloads its list while a dialog is open. The dialog must save over
  // the version that it began with, not over the newest one.
  const store = ({settings, revision}, name, agent, notice) =>
    run(() => setAgents(withAgent(settings, name, agent), revision), notice);

  if (!view) {
    return error ? (
      <Alert variant="danger" isInline title="Unable to read the agents">
        {error}
      </Alert>
    ) : (
      <Spinner size="xl" aria-label="Loading agents" />
    );
  }
  if (!view.enabled) {
    return (
      <>
        <Title headingLevel="h2">Agents</Title>
        <p>
          An agent is a program, such as an AI assistant, that manages the NAS for you within limits
          that you set. Set <code>nas.mcp.enable = true</code> in the configuration of the NAS to
          use agents.
        </p>
      </>
    );
  }
  const waiting = openCalls(view);
  const agents = Object.entries(view.settings.agents).sort(([a], [b]) => a.localeCompare(b));
  return (
    <>
      <Title headingLevel="h2">Agents</Title>
      {error ? (
        <Alert variant="warning" isInline title="This list may be old">
          {error}
        </Alert>
      ) : null}
      {view.error ? (
        <Alert variant="danger" isInline title="The settings are damaged, so no agent works">
          {view.error} The next agent that you add replaces them.
        </Alert>
      ) : null}
      {waiting.map((call) => (
        <WaitingCall
          key={call.id}
          call={call}
          busy={busy}
          answer={(asked, approve) =>
            run(
              () => answerAgent(asked.id, approve),
              approve ? "The agent can now repeat the call once." : "The call was refused.",
            ).catch(() => {})
          }
        />
      ))}
      {agents.map(([name, agent]) => (
        <Card key={name}>
          <CardHeader>
            <CardTitle>
              {agent.title}{" "}
              <StatusLabel level={agent.enabled ? "ok" : "neutral"}>
                {agent.enabled ? MODES.find(([mode]) => mode === agent.mode)?.[1] : "Off"}
              </StatusLabel>
            </CardTitle>
          </CardHeader>
          <CardBody>
            <p>
              Address: <code>{agentAddress(view.host, name)}</code>
              <br />
              Client ID: <code>nas-mcp-{name}</code>
            </p>
            <div className="nas-actions nas-actions--wrap">
              <Button
                variant="secondary"
                isDisabled={busy}
                aria-label={`Change ${name}`}
                onClick={() => setEdited({name, agent, view})}
              >
                Change
              </Button>
              <Button
                variant="secondary"
                isDisabled={busy}
                aria-label={`${agent.enabled ? "Turn off" : "Turn on"} ${name}`}
                onClick={() =>
                  store(
                    view,
                    name,
                    {...agent, enabled: !agent.enabled},
                    agent.enabled ? "The agent can do nothing any more." : "The agent is on.",
                  ).catch(() => {})
                }
              >
                {agent.enabled ? "Turn off" : "Turn on"}
              </Button>
              {agent.enabled ? null : (
                <Button
                  variant="danger"
                  isDisabled={busy}
                  aria-label={`Remove ${name}`}
                  onClick={() => store(view, name, null, "The agent was removed.").catch(() => {})}
                >
                  Remove
                </Button>
              )}
            </div>
          </CardBody>
        </Card>
      ))}
      {agents.length ? null : <p>No agent can use the NAS yet.</p>}
      <Button
        isDisabled={busy}
        onClick={() => setEdited({name: "", agent: newAgent(view.tools), view})}
      >
        Add an agent
      </Button>
      {edited ? (
        <AgentDialog
          key={edited.name}
          name={edited.name}
          agent={edited.agent}
          taken={Object.keys(edited.view.settings.agents)}
          tools={view.tools}
          onClose={() => setEdited(null)}
          onSave={(name, agent) =>
            store(edited.view, name, agent, "Saved. Authentik knows a new agent after a minute.")
          }
        />
      ) : null}
    </>
  );
}
