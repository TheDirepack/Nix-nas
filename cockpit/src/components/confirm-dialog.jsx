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

export function ConfirmDialog({title, error, busy, onConfirm, onCancel, children}) {
  return (
    <Modal isOpen variant={ModalVariant.small} aria-label={title} onClose={onCancel}>
      <ModalHeader title={title} titleIconVariant="warning" />
      <ModalBody>
        {children}
        {error ? <Alert variant="danger" isInline title={error} /> : null}
      </ModalBody>
      <ModalFooter>
        <Button variant="danger" onClick={onConfirm} isDisabled={busy}>
          Confirm
        </Button>
        <Button variant="link" onClick={onCancel} isDisabled={busy}>
          Cancel
        </Button>
      </ModalFooter>
    </Modal>
  );
}
