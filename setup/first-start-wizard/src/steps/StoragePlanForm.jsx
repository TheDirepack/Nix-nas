import React from 'react';
import {
  Alert, Button, Checkbox, ExpandableSection, FormGroup, HelperText, HelperTextItem, Radio, TextInput,
} from '@patternfly/react-core';
import {
  BACKEND_NAMES, diskLabel, diskUsable, findLayout, layoutFits, layoutsFor, matchingPreset, presetLabel, recommendedLayout,
  toggledDisk,
} from '../disks.js';
import { fetchJson } from '../http.js';
import { freePoolName, importablePools } from '../pools.js';
import ExistingPool from './ExistingPool.jsx';

const algorithmsFor = (options, backend) =>
  options?.algorithmsByBackend?.[backend] || options?.algorithms || [];

// What the operator creates when nothing is changed: the recommended proposal.
const initialSettings = (options) => {
  const pool = freePoolName(options);
  const [preset] = options.presets || [];
  const backend = preset?.backend || options.backend || 'zfs';
  const algos = algorithmsFor(options, backend);
  const algorithm = algos.includes(options.algorithm) ? options.algorithm : (algos[0] || options.algorithm);
  return {
    backend,
    devices: preset?.devices || [],
    topology: preset?.topology || 'single',
    pool,
    dataset: pool === options.pool ? options.dataset : `${pool}/nas`,
    algorithm,
  };
};

const AdvancedSettings = ({ options, settings, busy, onChange }) => {
  const { backend, devices, topology, pool, dataset, algorithm } = settings;
  const layouts = layoutsFor(backend);
  const algos = algorithmsFor(options, backend);
  const layoutOk = layoutFits(findLayout(topology, backend), devices.length);
  const select = (device, checked) => onChange(toggledDisk(settings, device, checked));
  const changeBackend = (nextBackend) => {
    const nextAlgos = algorithmsFor(options, nextBackend);
    onChange({
      backend: nextBackend,
      topology: recommendedLayout(devices.length, nextBackend),
      // The layouts of one backend are not those of the other.
      manualLayout: false,
      algorithm: nextAlgos.includes(algorithm) ? algorithm : (nextAlgos[0] || algorithm),
    });
  };
  const rename = (value) =>
    onChange(dataset === `${pool}/nas` ? { pool: value, dataset: `${value}/nas` } : { pool: value });
  return <>
    <FormGroup label="Storage backend" fieldId="wizard-pool-backend">
      <select id="wizard-pool-backend" value={backend} disabled={busy}
        onChange={(event) => changeBackend(event.target.value)}>
        {(options.backends || ['zfs', 'btrfs']).map((name) =>
          <option key={name} value={name}>{BACKEND_NAMES[name] || name}</option>)}
      </select>
    </FormGroup>
    <FormGroup label="Data disks" fieldId="wizard-data-disks">
      <div id="wizard-data-disks">
        {(options.devices || []).filter((device) => device.type === 'disk').map((device, index) =>
          <Checkbox key={device.path} id={`wizard-disk-${index}`} label={diskLabel(device)}
            isDisabled={!diskUsable(device) || busy} isChecked={devices.includes(device.stablePath)}
            onChange={(_event, checked) => select(device.stablePath, checked)} />)}
      </div>
    </FormGroup>
    <FormGroup label="Pool layout" fieldId="wizard-pool-topology">
      <select id="wizard-pool-topology" value={topology} disabled={busy}
        onChange={(event) => onChange({ topology: event.target.value, manualLayout: true })}>
        {layouts.map((layout) => <option key={layout.value} value={layout.value}>{layout.label}</option>)}
      </select>
      {devices.length > 0 && !layoutOk && <HelperText>
        <HelperTextItem variant="error">This layout does not fit {devices.length} selected disk{devices.length === 1 ? '' : 's'}.</HelperTextItem>
      </HelperText>}
    </FormGroup>
    <FormGroup label="Pool name" fieldId="wizard-pool-name">
      <TextInput id="wizard-pool-name" value={pool} isDisabled={busy}
        onChange={(_event, value) => rename(value.trim())} />
    </FormGroup>
    <FormGroup label="Dataset of the appliance" fieldId="wizard-pool-dataset">
      <TextInput id="wizard-pool-dataset" value={dataset} isDisabled={busy}
        onChange={(_event, value) => onChange({ dataset: value.trim() })} />
    </FormGroup>
    <FormGroup label="Cipher" fieldId="wizard-pool-cipher">
      <select id="wizard-pool-cipher" value={algorithm} disabled={busy}
        onChange={(event) => onChange({ algorithm: event.target.value })}>
        {algos.map((name) => <option key={name} value={name}>{name}</option>)}
      </select>
      <HelperText>
        <HelperTextItem>Used when you keep the encryption on. You decide that when you review the plan.</HelperTextItem>
      </HelperText>
    </FormGroup>
  </>;
};

const StoragePlanForm = ({ onCreated, onRefresh, onCancel }) => {
  const [options, setOptions] = React.useState(null);
  const [settings, setSettings] = React.useState(null);
  const [advanced, setAdvanced] = React.useState(false);
  const [creating, setCreating] = React.useState(false);
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    fetchJson('api/storage-options').then((value) => {
      if (cancelled) return;
      setOptions(value);
      setSettings(initialSettings(value));
      setAdvanced(!value.presets?.length);
      // A new pool must not be what a click too many makes of a disk with data.
      setCreating(!value.poolPresent && importablePools(value).length === 0);
    }).catch((reason) => {
      if (!cancelled) setError(reason.message);
    });
    return () => { cancelled = true; };
  }, []);

  const change = (values) => {
    setError('');
    setSettings((current) => ({ ...current, ...values }));
  };
  const presets = options?.presets || [];
  const pools = importablePools(options);
  const ready = options?.poolPresent || (creating && settings && settings.pool && settings.dataset &&
    layoutFits(findLayout(settings.topology, settings.backend), settings.devices.length));

  const create = async () => {
    setBusy(true);
    setError('');
    try {
      const { devices, topology, manualLayout, ...names } = settings;
      const request = options.poolPresent
        ? { storage: { createPool: false } }
        : { storage: { createPool: true, devices, topology, wipeDevices: true }, ...names };
      const plan = await fetchJson('api/first-start/plan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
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
    <p>Choose where this appliance keeps its data. Creating a plan does not format disks.
      You will review the exact devices and confirm erasure before running setup.</p>
    {error && <Alert variant="danger" isInline title="Storage plan unavailable">{error}</Alert>}
    {!options && !error && <p>Inspecting storage devices...</p>}
    {options?.poolPresent && <p>The pool {options.pool} is ready. Setup will use it without recreating it.</p>}
    {pools.map((pool) => <ExistingPool key={pool.name} pool={pool} onImported={(value) => {
      setCreating(false);
      setOptions(value);
    }} />)}
    {pools.length > 0 && !creating && <Button variant="secondary" onClick={() => setCreating(true)}>
      Create a new pool instead
    </Button>}
    {creating && settings && !options.poolPresent && <>
      {presets.length > 0
        ? <FormGroup role="radiogroup" label="Proposed pools" fieldId="wizard-presets">
          <div id="wizard-presets">
            {presets.map((preset, index) => <Radio key={`${preset.backend || 'zfs'}-${preset.topology}-${index}`} id={`wizard-preset-${preset.backend || 'zfs'}-${preset.topology}-${index}`}
              name="wizard-preset" isDisabled={busy}
              label={`${presetLabel(preset)}${index === 0 ? ' (recommended)' : ''}`}
              isChecked={matchingPreset(presets, settings) === index}
              onChange={() => {
                const nextBackend = preset.backend || options.backend || 'zfs';
                const nextAlgos = algorithmsFor(options, nextBackend);
                change({
                  backend: nextBackend,
                  devices: preset.devices,
                  topology: preset.topology,
                  manualLayout: false,
                  algorithm: nextAlgos.includes(settings.algorithm) ? settings.algorithm : (nextAlgos[0] || settings.algorithm),
                });
              }} />)}
          </div>
          <HelperText>
            <HelperTextItem>These propose pools for the empty disks, including Btrfs when disks differ in size. Under Advanced you can choose backend, disks, layout, and everything else.</HelperTextItem>
          </HelperText>
        </FormGroup>
        : <p>There is no empty disk to propose a pool for. Select the disks yourself.</p>}
      <ExpandableSection toggleText="Advanced" isExpanded={advanced} onToggle={(_event, open) => setAdvanced(open)}>
        <AdvancedSettings options={options} settings={settings} busy={busy} onChange={change} />
      </ExpandableSection>
    </>}
    {(creating || options?.poolPresent) && <Button onClick={create} isLoading={busy} isDisabled={busy || !ready}>
      Review storage plan
    </Button>}
    {onCancel
      ? <Button variant="link" onClick={onCancel} isDisabled={busy}>Keep the current plan</Button>
      : <Button variant="link" onClick={onRefresh} isDisabled={busy}>Refresh plan</Button>}
  </div>;
};

export default StoragePlanForm;
