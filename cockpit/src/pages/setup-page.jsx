import React, {useState} from "react";
import {
  Button,
  Card,
  CardBody,
  CardTitle,
  Form,
  FormGroup,
  HelperText,
  HelperTextItem,
  TextInput,
  Title,
} from "@patternfly/react-core";
import {apiInput} from "../api.js";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {setupModel} from "../view-model.js";

export function SetupPage({data, mutate, busy}) {
  const model = setupModel(data || {});
  const [note, setNote] = useState("");
  const {ask, dialog} = useConfirm(busy);
  const reconcile = (event) => {
    event.preventDefault();
    const text = note.trim();
    if (!text) return;
    ask({
      title: "Acknowledge completed recovery?",
      text: "Confirm only after you checked and repaired what stopped setup. Setup can run again afterwards.",
      action: async () => {
        await mutate(() => apiInput(["first-start-reconcile"], {note: text}));
        setNote("");
      },
    });
  };
  return (
    <Card>
      <CardBody>
        <Title headingLevel="h2">First start</Title>
        <CardTitle>{model.status}</CardTitle>
        <p>{model.message}</p>
        {model.journal?.status === "manual-recovery-required" ? (
          <Form onSubmit={reconcile}>
            <FormGroup label="Recovery note" fieldId="recovery-note" isRequired>
              <TextInput
                id="recovery-note"
                aria-describedby="recovery-note-help"
                value={note}
                onChange={(_event, value) => setNote(value)}
              />
              <HelperText id="recovery-note-help">
                <HelperTextItem>
                  Say what you checked and repaired. The note is kept with the record of setup.
                </HelperTextItem>
              </HelperText>
            </FormGroup>
            <Button type="submit" isDisabled={busy || !note.trim()}>
              Acknowledge completed recovery
            </Button>
          </Form>
        ) : null}
        {!model.complete && data?.protectedReady !== true ? (
          <Button component="a" href="/setup/" target="_top">
            Open setup wizard
          </Button>
        ) : null}
        {dialog}
      </CardBody>
    </Card>
  );
}
