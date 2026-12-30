import React from 'react';
import { Alert, Button, FormGroup, Checkbox, Label, HelperText, HelperTextItem } from '@patternfly/react-core';
import { BACKEND_NAMES, findLayout, plannedDevice } from '../disks.js';
import { planStatusLabel } from '../setup-state.js';
import StoragePlanForm from './StoragePlanForm.jsx';

const StorageStep = ({
  plan,
  planError,
  allowDestructive,
  onAllowDestructive,
  encryptStorage,
  fixedEncryption,
  onEncryptStorage,
  onRefresh,
  onCreated,
}) => {
  const [changing, setChanging] = React.useState(false);
  if (planError) {
    return (
      <div className="nas-wizard-step nas-wizard-message">
        <Alert variant="danger" isInline title="Storage plan unavailable">
          {planError}
        </Alert>
        <div className="nas-storage-actions">
          <p>Configure or partition the disks in Cockpit, then return here and refresh the plan.</p>
          <div className="nas-storage-links">
            <Button component="a" href="/cockpit/storage" target="_blank" rel="noreferrer">
              Open Storage
            </Button>
            <Button component="a" href="/cockpit/system/terminal" target="_blank" rel="noreferrer" variant="secondary">
              Open Terminal
            </Button>
            <Button variant="link" onClick={onRefresh}>
              Refresh plan
            </Button>
          </div>
        </div>
      </div>
    );
  }
  if (!plan) {
    return <p className="nas-wizard-step nas-wizard-message">Loading the storage plan...</p>;
  }
  if (plan.status === 'configuration-missing' || (changing && plan.planReplaceable)) {
    return (
      <StoragePlanForm
        onCreated={(value) => {
          setChanging(false);
          onCreated(value);
        }}
        onRefresh={onRefresh}
        onCancel={changing ? () => setChanging(false) : undefined}
      />
    );
  }
  const storage = plan.storage || {};
  return (
    <div className="nas-wizard-step">
      <p className="nas-wizard-intro">
        Review the storage plan published by the appliance. Pools are created exactly as reviewed;
        partition disks in Cockpit before you continue.
      </p>
      <div className="nas-storage-actions">
        <h2>Need to change the disk layout?</h2>
        <p>
          {plan.planReplaceable ? 'Choose other disks or another pool layout here, or use ' : 'Use '}
          Cockpit to partition disks or import an existing pool, then come back and refresh this plan.
        </p>
        <div className="nas-storage-links">
          {plan.planReplaceable && (
            <Button variant="secondary" onClick={() => setChanging(true)}>
              Change storage plan
            </Button>
          )}
          <Button component="a" href="/cockpit/storage" target="_blank" rel="noreferrer" variant="secondary">
            Open Storage
          </Button>
          <Button component="a" href="/cockpit/system/terminal" target="_blank" rel="noreferrer" variant="secondary">
            Open Terminal
          </Button>
          <Button variant="link" onClick={onRefresh}>
            Refresh plan
          </Button>
        </div>
      </div>
      <FormGroup label="Status" fieldId="wizard-plan-status">
        <Label color={plan.status === 'ready' ? 'green' : 'orange'}>{planStatusLabel(plan.status)}</Label>
        {plan.status !== 'ready' && plan.message && (
          <HelperText>
            <HelperTextItem variant="warning">{plan.message}</HelperTextItem>
          </HelperText>
        )}
      </FormGroup>
      {storage.backend && (
        <FormGroup label="Storage backend" fieldId="wizard-plan-backend">
          <div id="wizard-plan-backend" className="nas-readonly-value">
            {BACKEND_NAMES[storage.backend] || storage.backend}
          </div>
        </FormGroup>
      )}
      <FormGroup label="Pool" fieldId="wizard-plan-pool">
        <div id="wizard-plan-pool" className="nas-readonly-value">{storage.pool || 'Not specified'}</div>
      </FormGroup>
      <FormGroup label="Dataset" fieldId="wizard-plan-dataset">
        <div id="wizard-plan-dataset" className="nas-readonly-value">{storage.dataset || 'Not specified'}</div>
      </FormGroup>
      {storage.createPool && (
        <FormGroup label="Layout" fieldId="wizard-plan-layout">
          <div id="wizard-plan-layout" className="nas-readonly-value">
            {findLayout(storage.topology, storage.backend)?.label || storage.topology}
          </div>
        </FormGroup>
      )}
      <Checkbox
        id="wizard-encrypt-storage"
        label="Encrypt the data with a key that is stored in KeePassXC"
        isChecked={encryptStorage}
        isDisabled={fixedEncryption !== null}
        onChange={(_event, checked) => onEncryptStorage(checked)}
      />
      <HelperText>
        <HelperTextItem>
          {fixedEncryption === null
            ? 'Recommended. KeePassXC stays on the system disk, so it can provide the key before the data is unlocked.'
            : 'This choice is fixed by the existing storage or the interrupted setup.'}
        </HelperTextItem>
      </HelperText>
      <FormGroup label="Devices" fieldId="wizard-plan-devices">
        <ul id="wizard-plan-devices" className="nas-device-list">
          {Array.isArray(storage.devices) && storage.devices.length ? (
            storage.devices.map((device) => <li key={device}>{plannedDevice(storage, device)}</li>)
          ) : (
            <li>No block devices are listed in the current plan.</li>
          )}
        </ul>
        <HelperText>
          <HelperTextItem>These exact devices are used for pool creation. Verify the list before allowing a destructive operation.</HelperTextItem>
        </HelperText>
      </FormGroup>
      {plan.requiresDestructiveConfirmation && (
        <Checkbox
          id="wizard-destructive"
          label="I understand the listed devices will be wiped when the new pool is created"
          isChecked={allowDestructive}
          onChange={(_event, checked) => onAllowDestructive(checked)}
        />
      )}
    </div>
  );
};

export default StorageStep;
