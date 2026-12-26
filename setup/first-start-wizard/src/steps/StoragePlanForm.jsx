import React from 'react';
import { Alert, Button, Checkbox, FormGroup, HelperText, HelperTextItem } from '@patternfly/react-core';
import { LAYOUTS, diskLabel, diskUsable, layoutFits, recommendedLayout } from '../disks.js';
import { fetchJson } from '../http.js';
import { importablePools } from '../pools.js';
import ExistingPool from './ExistingPool.jsx';

const StoragePlanForm = ({ onCreated, onRefresh, onCancel }) => {
  const [options, setOptions] = React.useState(null);
  const [devices, setDevices] = React.useState([]);
  const [chosenLayout, setChosenLayout] = React.useState('');
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    fetchJson('api/storage-options').then((value) => {
      if (!cancelled) setOptions(value);
    }).catch((reason) => {
      if (!cancelled) setError(reason.message);
    });
    return () => { cancelled = true; };
  }, []);

  const topology = chosenLayout || recommendedLayout(devices.length);
  const enoughDisks = layoutFits(LAYOUTS.find((layout) => layout.value === topology), devices.length);

  const pools = importablePools(options);

  const create = async () => {
    setBusy(true);
    setError('');
    try {
      const storage = options.poolPresent
        ? { createPool: false }
        : { createPool: true, devices, topology, wipeDevices: true };
      const plan = await fetchJson('api/first-start/plan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ storage }),
      });
      onCreated(plan);
    } catch (reason) {
      setError(reason.message);
    } finally {
      setBusy(false);
    }
  };

  return <div className="nas-wizard-step">
    <h2>Create the storage plan</h2>
    <p>Select the data disks for this appliance. Creating a plan does not format disks.
      You will review the exact devices and confirm erasure before running setup.</p>
    {error && <Alert variant="danger" isInline title="Storage plan unavailable">{error}</Alert>}
    {!options && !error && <p>Inspecting storage devices...</p>}
    {options?.poolPresent && <p>The configured ZFS pool already exists. Setup will use it without recreating it.</p>}
    {pools.own && <ExistingPool options={options} pool={pools.own} onImported={setOptions} />}
    {pools.others.length > 0 && <Alert variant="info" isInline title="The disks hold other pools">
      This appliance uses the pool {options.pool}. To keep {pools.others.map((pool) => pool.name).join(', ')}, set
      nas.zfsPool and nas.zfsDataset in /etc/nixos/machine/local.nix to its name, run nas-rebuild switch, and open this page again.
    </Alert>}
    {options && !options.poolPresent && !pools.own && <>
      <FormGroup label="Data disks" fieldId="wizard-data-disks">
        <div id="wizard-data-disks">
          {(options.devices || []).filter((device) => device.type === 'disk').map((device, index) =>
            <Checkbox key={device.path} id={`wizard-disk-${index}`} label={diskLabel(device)}
              isDisabled={!diskUsable(device) || busy} isChecked={devices.includes(device.stablePath)}
              onChange={(_event, checked) => {
                setError('');
                setDevices((current) => checked
                  ? [...current, device.stablePath] : current.filter((path) => path !== device.stablePath));
              }} />)}
        </div>
      </FormGroup>
      <FormGroup label="Pool layout" fieldId="wizard-pool-topology">
        <select id="wizard-pool-topology" value={topology} disabled={busy} onChange={(event) => {
          setError('');
          setChosenLayout(event.target.value);
        }}>
          {LAYOUTS.map((layout) => <option key={layout.value} value={layout.value}>{layout.label}</option>)}
        </select>
        {devices.length > 0 && !enoughDisks && <HelperText>
          <HelperTextItem variant="error">This layout does not fit {devices.length} selected disk{devices.length === 1 ? '' : 's'}.</HelperTextItem>
        </HelperText>}
      </FormGroup>
    </>}
    {!pools.own && <Button onClick={create} isLoading={busy} isDisabled={busy || !options || (!options.poolPresent && !enoughDisks)}>
      Review storage plan
    </Button>}
    {onCancel
      ? <Button variant="link" onClick={onCancel} isDisabled={busy}>Keep the current plan</Button>
      : <Button variant="link" onClick={onRefresh} isDisabled={busy}>Refresh plan</Button>}
  </div>;
};

export default StoragePlanForm;
