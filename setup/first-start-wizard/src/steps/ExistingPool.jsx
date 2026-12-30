import React from 'react';
import { Alert, Button, Checkbox, FormGroup, TextInput } from '@patternfly/react-core';
import { fetchJson } from '../http.js';
import { importProblem, volumeLabel } from '../pools.js';

const post = (path, body) =>
  fetchJson(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

// Shows the pool of another system before it is imported.
const ExistingPool = ({ pool, onImported }) => {
  const [dataset, setDataset] = React.useState(`${pool.name}/nas`);
  const [inspection, setInspection] = React.useState(null);
  const [released, setReleased] = React.useState(false);
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(false);

  const run = async (action) => {
    setBusy(true);
    setError('');
    try {
      await action();
    } catch (reason) {
      setError(reason.message);
    } finally {
      setBusy(false);
    }
  };
  const problem = inspection ? (dataset ? importProblem(dataset, inspection) : 'Enter a dataset below this pool.') : '';

  return (
    <div id={`wizard-existing-pool-${pool.name}`}>
      <p>
        The disks hold the ZFS pool {pool.name} ({pool.state}). Setup can use it and keeps everything in it. The
        appliance adds a dataset for its own data.
      </p>
      {pool.notice && <p>{pool.notice}</p>}
      {error && <Alert variant="danger" isInline title="The pool cannot be used">{error}</Alert>}
      {!inspection && (
        <Button onClick={() => run(async () => setInspection(await post('api/storage/inspect', { pool: pool.name })))}
          isLoading={busy} isDisabled={busy}>
          Show what the pool holds
        </Button>
      )}
      {inspection && (
        <>
          {inspection.volumes.length ? (
            <ul id={`wizard-volumes-${pool.name}`} className="nas-device-list">
              {inspection.volumes.map((volume) => <li key={volume.name}>{volumeLabel(volume)}</li>)}
            </ul>
          ) : (
            <p id={`wizard-volumes-${pool.name}`}>The pool holds no datasets or block devices besides its root.</p>
          )}
          <FormGroup label="Dataset of the appliance" fieldId={`wizard-dataset-${pool.name}`}>
            <TextInput id={`wizard-dataset-${pool.name}`} value={dataset} isDisabled={busy}
              onChange={(_event, value) => setDataset(value.trim())} />
          </FormGroup>
          {problem && <Alert variant="warning" isInline title="Check this first">{problem}</Alert>}
          {pool.usedElsewhere && (
            <Checkbox id={`wizard-released-${pool.name}`} isChecked={released} isDisabled={busy}
              label="The system that used this pool is off or no longer has these disks. Two systems that write to one pool destroy it."
              onChange={(_event, checked) => setReleased(checked)} />
          )}
          <Button isLoading={busy}
            isDisabled={busy || !dataset || inspection.blocking.length > 0 || (pool.usedElsewhere && !released)}
            onClick={() => run(async () => onImported(await post('api/storage/import', { pool: pool.name, dataset, usedElsewhere: pool.usedElsewhere })))}>
            Import the pool
          </Button>
          <p>The import does not upgrade the pool, so the other system can still read it later.</p>
        </>
      )}
    </div>
  );
};

export default ExistingPool;
