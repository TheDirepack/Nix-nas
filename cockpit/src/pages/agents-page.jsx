import React, {useState} from "react";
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
import {agentAddress, modeBadge, newAgent, openCalls, withAgent} from "../agents-model.js";
import {answerAgent, api, setAgents} from "../api.js";
import {AgentDialog} from "../components/agent-dialog.jsx";
import {OutputBlock} from "../components/output-block.jsx";
import {StatusLabel} from "../components/status-label.jsx";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {usePoll} from "../hooks/use-poll.js";

const REFRESH_MS = 10_000;
const readAgents = () => api(["agents"]);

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
        <details open>
          <summary>Everything that it sent</summary>
          <OutputBlock>{call.arguments}</OutputBlock>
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
  const {data: view, error, refresh: load} = usePoll(readAgents, REFRESH_MS);
  const [edited, setEdited] = useState(null);
  const {ask, dialog} = useConfirm(busy);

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
              <StatusLabel level={modeBadge(agent)[0]}>{modeBadge(agent)[1]}</StatusLabel>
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
                  onClick={() =>
                    ask({
                      title: `Remove ${name}?`,
                      text: `${agent.title} and its settings are deleted. It cannot sign in any more.`,
                      action: () => store(view, name, null, "The agent was removed."),
                    })
                  }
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
        onClick={() => {
          const add = () => setEdited({name: "", agent: newAgent(view.tools), view});
          if (!view.error) return add();
          ask({
            title: "Replace the damaged settings?",
            text: "Saving a new agent replaces all settings of the agents. What the damaged file holds is lost.",
            action: add,
          });
        }}
      >
        Add an agent
      </Button>
      {dialog}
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
