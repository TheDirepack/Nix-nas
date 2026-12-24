import React from "react";
import {
  Alert,
  Button,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
} from "@patternfly/react-core";

export function ConfirmDialog({title, phase, error, busy, onConfirm, onCancel, children}) {
  const running = phase === "running";
  const unknown = phase === "unknown";
  return (
    <Modal isOpen variant={ModalVariant.small} aria-label={title} onClose={onCancel}>
      <ModalHeader title={title} titleIconVariant="warning" />
      <ModalBody>
        {children}
        {error ? (
          <Alert
            variant={unknown ? "warning" : "danger"}
            isInline
            title={unknown ? "It is unknown whether this took effect" : error}
          >
            {unknown ? `Check the current state before you try again. ${error}` : null}
          </Alert>
        ) : null}
      </ModalBody>
      <ModalFooter>
        {unknown ? null : (
          <Button
            variant="danger"
            onClick={onConfirm}
            isDisabled={busy || running}
            isLoading={running}
          >
            Confirm
          </Button>
        )}
        <Button variant="link" onClick={onCancel} isDisabled={running}>
          {unknown ? "Close" : "Cancel"}
        </Button>
      </ModalFooter>
    </Modal>
  );
}
