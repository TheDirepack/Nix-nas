import React, {useState} from "react";
import {
  Alert,
  Button,
  Checkbox,
  Form,
  FormGroup,
  FormSelect,
  FormSelectOption,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import {MODES, NUMBERS, effectText, fromForm, reachable, toForm, toggled} from "../agents-model.js";
import {isApplicationName} from "../api.js";
import {message} from "../lib/format.js";

const LISTS = [
  [
    "redirects",
    "Addresses for the sign-in",
    "The program shows its address, for example http://localhost:33418/callback. One in each line.",
  ],
  ["applications", "Applications", "Names of the applications that it may touch, or * for all."],
  ["users", "Accounts", "Names of the accounts that it may touch, or * for all."],
];

// name is empty for a new agent.
export function AgentDialog({name, agent, taken, tools, onSave, onClose}) {
  const [id, setId] = useState(name);
  const [form, setForm] = useState(() => toForm(agent));
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const change = (field, value) => setForm((current) => ({...current, [field]: value}));
  const title = name ? `Change ${name}` : "Add an agent";

  const save = async () => {
    setError("");
    if (!isApplicationName(id) || id.length > 40) {
      setError("Name: use up to 40 lowercase letters, digits and dashes.");
      return;
    }
    if (!name && taken.includes(id)) {
      setError("An agent has this name already.");
      return;
    }
    setRunning(true);
    try {
      await onSave(id, fromForm(form));
      onClose();
    } catch (reason) {
      setError(message(reason));
      setRunning(false);
    }
  };

  return (
    <Modal isOpen variant={ModalVariant.medium} aria-label={title} onClose={onClose}>
      <ModalHeader title={title} />
      <ModalBody>
        <Form onSubmit={(event) => event.preventDefault()}>
          <FormGroup label="Name in the address" fieldId="agent-name" isRequired>
            <TextInput
              id="agent-name"
              value={id}
              onChange={(_event, value) => setId(value)}
              isDisabled={Boolean(name)}
              autoComplete="off"
            />
          </FormGroup>
          <FormGroup label="Title" fieldId="agent-title" isRequired>
            <TextInput
              id="agent-title"
              value={form.title}
              onChange={(_event, value) => change("title", value)}
              autoComplete="off"
            />
          </FormGroup>
          <Checkbox
            id="agent-enabled"
            label="May use the NAS"
            isChecked={form.enabled}
            onChange={(_event, on) => change("enabled", on)}
          />
          <FormGroup label="It may at most" fieldId="agent-mode">
            <FormSelect
              id="agent-mode"
              value={form.mode}
              onChange={(_event, value) => change("mode", value)}
            >
              {MODES.map(([value, label]) => (
                <FormSelectOption key={value} value={value} label={label} />
              ))}
            </FormSelect>
          </FormGroup>
          {LISTS.map(([field, label, help]) => (
            <FormGroup key={field} label={label} fieldId={`agent-${field}`}>
              <TextArea
                id={`agent-${field}`}
                aria-describedby={`agent-${field}-help`}
                value={form[field]}
                onChange={(_event, value) => change(field, value)}
                rows={2}
              />
              <div id={`agent-${field}-help`} className="nas-muted">
                {help}
              </div>
            </FormGroup>
          ))}
          <FormGroup role="group" label="Tools" fieldId="agent-tools">
            {tools.map((tool) => {
              const has = form.tools.includes(tool.name);
              const works = reachable(tool, form.mode);
              return (
                <div key={tool.name} className="nas-tool">
                  <Checkbox
                    id={`tool-${tool.name}`}
                    label={tool.title}
                    description={`${tool.description} (${effectText(tool)}${works ? "" : ", not with this limit"})`}
                    isChecked={has}
                    onChange={(_event, on) => change("tools", toggled(form.tools, tool.name, on))}
                  />
                  {has && works && !tool.asks ? (
                    <Checkbox
                      id={`ask-${tool.name}`}
                      label={`Ask before each use of “${tool.title}”`}
                      isChecked={form.approval.includes(tool.name)}
                      onChange={(_event, on) =>
                        change("approval", toggled(form.approval, tool.name, on))
                      }
                    />
                  ) : null}
                </div>
              );
            })}
          </FormGroup>
          {NUMBERS.map(([field, label, least, most]) => (
            <FormGroup key={field} label={label} fieldId={`agent-${field}`}>
              <TextInput
                id={`agent-${field}`}
                type="number"
                min={least}
                max={most}
                value={form[field]}
                onChange={(_event, value) => change(field, value)}
              />
            </FormGroup>
          ))}
          <p className="nas-muted">Two equal hours mean the whole day.</p>
          {error ? <Alert variant="danger" isInline title={error} /> : null}
        </Form>
      </ModalBody>
      <ModalFooter>
        <Button onClick={save} isLoading={running} isDisabled={running}>
          Save
        </Button>
        <Button variant="link" onClick={onClose} isDisabled={running}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
}
