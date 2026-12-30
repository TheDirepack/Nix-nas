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
  TextInput,
} from "@patternfly/react-core";
import {changeRejected, reviewDisks} from "../api.js";
import {NEW_GROUPS, choiceComplete, choiceHint, confirmed, diskLabel} from "../disks-model.js";
import {message} from "../lib/format.js";

// Chooses the new disks, shows what the change does, and asks for the serial
// number of each disk that it erases. question is the request without disks.
export function DiskChangeDialog({question, disks, onChange, onClose}) {
  const {title, request} = question;
  const [chosen, setChosen] = useState(request.disks || []);
  const [layout, setLayout] = useState("mirror");
  const [plan, setPlan] = useState(null);
  const [typed, setTyped] = useState([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [unknown, setUnknown] = useState(false);
  const adds = request.action === "add";
  const grows = request.action === "grow";
  const full = {...request, disks: chosen, ...(adds ? {layout} : {})};
  const hint = choiceHint(request.action, layout, chosen);

  const attempt = async (work) => {
    setRunning(true);
    setError("");
    setUnknown(false);
    try {
      await work();
    } catch (reason) {
      setError(message(reason));
      setUnknown(!changeRejected(reason));
    } finally {
      setRunning(false);
    }
  };
  const review = () =>
    attempt(async () => {
      setPlan(await reviewDisks(full));
      setTyped([]);
    });
  const change = () =>
    attempt(async () => {
      await onChange({...full, reviewed: plan.reviewed, confirmed: typed});
      onClose();
    });
  const toggle = (path, on) =>
    setChosen(on ? [...chosen, path] : chosen.filter((other) => other !== path));

  return (
    <Modal
      isOpen
      variant={ModalVariant.medium}
      aria-label={title}
      onClose={running ? undefined : onClose}
    >
      <ModalHeader title={title} titleIconVariant={plan ? "warning" : undefined} />
      <ModalBody>
        <Form onSubmit={(event) => event.preventDefault()}>
          {plan ? (
            <>
              <ul>
                {plan.facts.map((fact) => (
                  <li key={fact}>{fact}</li>
                ))}
              </ul>
              {plan.erases.map((disk, index) => (
                <FormGroup
                  key={disk.path}
                  fieldId={`confirm-disk-${index}`}
                  label={`Type ${disk.name} to erase this disk`}
                >
                  <p>
                    {disk.contents?.length
                      ? `It holds: ${disk.contents.join(", ")}. All of it is lost.`
                      : "Nothing was found on it. Compare the serial number with the label of the disk."}
                  </p>
                  <TextInput
                    id={`confirm-disk-${index}`}
                    value={typed[index] || ""}
                    onChange={(_event, value) =>
                      setTyped(plan.erases.map((_, at) => (at === index ? value : typed[at] || "")))
                    }
                    isDisabled={running || unknown}
                    autoComplete="off"
                  />
                </FormGroup>
              ))}
            </>
          ) : (
            <>
              {adds ? (
                <FormGroup label="Layout" fieldId="new-group-layout">
                  <FormSelect
                    id="new-group-layout"
                    value={layout}
                    onChange={(_event, value) => setLayout(value)}
                  >
                    {NEW_GROUPS.map(([id, label, least]) => (
                      <FormSelectOption
                        key={id}
                        value={id}
                        label={least > 1 ? `${label}, at least ${least} disks` : label}
                      />
                    ))}
                  </FormSelect>
                </FormGroup>
              ) : null}
              {grows ? <p>Choose “Show the effect” to continue.</p> : null}
              {!grows && !request.disks ? (
                <FormGroup role="group" label={adds ? "New disks" : "New disk"} fieldId="new-disks">
                  {disks.length ? (
                    disks.map((disk) => (
                      <Checkbox
                        key={disk.path}
                        id={`new-${disk.path}`}
                        label={diskLabel(disk)}
                        isChecked={chosen.includes(disk.path)}
                        onChange={(_event, on) =>
                          adds ? toggle(disk.path, on) : setChosen(on ? [disk.path] : [])
                        }
                      />
                    ))
                  ) : (
                    <p>Connect a new disk first. The list has every disk that nothing uses.</p>
                  )}
                </FormGroup>
              ) : null}
              {hint ? <p role="status">{hint}</p> : null}
            </>
          )}
          {error ? (
            <Alert
              variant={plan && unknown ? "warning" : "danger"}
              isInline
              title={plan && unknown ? "It is unknown how far the change got" : error}
            >
              {plan && unknown ? `Look at the pool before you try again. ${error}` : null}
            </Alert>
          ) : null}
        </Form>
      </ModalBody>
      <ModalFooter>
        {plan ? (
          unknown ? null : (
            <Button
              variant="danger"
              onClick={change}
              isLoading={running}
              isDisabled={running || !confirmed(plan, typed)}
            >
              {plan.erases.length ? "Erase and continue" : "Continue"}
            </Button>
          )
        ) : (
          <Button
            onClick={review}
            isLoading={running}
            isDisabled={running || (!grows && !choiceComplete(request.action, layout, chosen))}
          >
            Show the effect
          </Button>
        )}
        <Button variant="link" onClick={onClose} isDisabled={running}>
          {unknown ? "Close" : "Cancel"}
        </Button>
      </ModalFooter>
    </Modal>
  );
}
