import React from 'react';
import { Alert, Button, Spinner, useWizardContext } from '@patternfly/react-core';
import { BACKEND_NAMES, findLayout, plannedDevice } from '../disks.js';
import { RecoveryAlert } from '../SetupNotice.jsx';
import { jobRecoveryMessage } from '../setup-state.js';
import { setupActions, submissionProblem } from '../setup-machine.js';

const ConfirmStep = ({
  administrator,
  accountProblem,
  keePassPassword,
  allowDestructive,
  encryptStorage,
  plan,
  onRefreshPlan,
  setup,
}) => {
  const { phase, request, job, capability, error, interrupted, recovery } = setup.state;
  const actions = setupActions(setup.state);
  const problem = submissionProblem({ accountProblem, plan, allowDestructive });
  const recoveryMessage = ['required', 'checking'].includes(recovery.step) ? jobRecoveryMessage(job) : '';
  const { goToPrevStep } = useWizardContext();

  const recheckRecovery = () => {
    setup.recheck();
    onRefreshPlan();
  };

  const submit = () =>
    setup.submit({
      password: keePassPassword,
      administrator: {
        username: administrator.username,
        name: administrator.name,
        email: administrator.email,
        password: administrator.password,
      },
      planDigest: plan.planDigest,
      devices: (plan.storage && plan.storage.devices) || [],
      allowDestructiveStorage: allowDestructive,
      encryptStorage,
    });

  const storage = plan?.storage || {};
  const startedAt = job?.startedAt;
  const [now, setNow] = React.useState(Date.now);
  React.useEffect(() => {
    if (phase !== 'running' || !Number.isFinite(startedAt)) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [phase, startedAt]);
  const elapsed = Number.isFinite(startedAt) ? Math.max(0, Math.floor(now / 1000 - startedAt)) : null;
  const reviewing = actions.submit && administrator.username && plan?.storage;
  const canReturn = phase !== 'complete' && phase !== 'restarting';
  return (
    <div>
      {reviewing && (
        <>
          <p>
            Finishing setup applies the reviewed plan: it creates the storage,
            initializes the KeePassXC database and secrets, creates the configured
            accounts plus your administrator, and verifies the stack. The appliance
            reboots afterwards.
          </p>
          <ul>
            <li>Administrator: {administrator.username}</li>
            {storage.backend && <li>Storage backend: {BACKEND_NAMES[storage.backend] || storage.backend}</li>}
            <li>Pool: {storage.pool}</li>
            {storage.createPool && (
              <li>Pool layout: {findLayout(storage.topology, storage.backend)?.label || storage.topology}</li>
            )}
            {storage.dataset && <li>Dataset: {storage.dataset}</li>}
            <li>Encryption of the data: {encryptStorage ? 'Enabled' : 'Disabled'}</li>
            <li>
              Devices: {(storage.devices || []).map((device) => plannedDevice(storage, device)).join(', ') || '(none)'}
            </li>
          </ul>
          {/* A warning to decide on: it goes once the run is asked for. The VM
              browser test tells it from a failure by its id. */}
          {plan.requiresDestructiveConfirmation && request !== 'submit' && (
            <Alert variant="danger" isInline title="The listed devices will be wiped" id="wizard-wipe-warning">
              Running setup erases everything on them to create the pool. It cannot be undone.
            </Alert>
          )}
        </>
      )}
      {actions.submit && problem && <Alert variant="warning" isInline title={problem} />}
      {phase === 'uncertain' && (
        <Alert variant="warning" isInline title="Setup may have started">
          <p>
            The appliance did not confirm the submission. Check for a running setup before you do anything else; the
            page does not submit it twice.
          </p>
          <p>{error}</p>
        </Alert>
      )}
      {error && phase !== 'uncertain' && <Alert variant="danger" isInline title={error} />}
      {interrupted && phase === 'running' && (
        <Alert variant="warning" isInline title="Reconnecting to setup progress">
          Protected services are restarting. This page will keep checking the existing setup job without
          resubmitting it.
        </Alert>
      )}
      {phase === 'running' && (
        <Alert variant="info" isInline title="Setup is in progress">
          <Spinner size="md" aria-hidden="true" />
          <p>{job.message || 'Configuring the appliance. This can take several minutes.'}</p>
          {elapsed !== null && <p>Elapsed time: {Math.floor(elapsed / 60)}m {elapsed % 60}s</p>}
        </Alert>
      )}
      {phase === 'failed' && request !== 'submit' && (
        <Alert variant="danger" isInline title="Setup failed">
          {job.error || job.message || 'Read the setup journal for details before retrying.'}
        </Alert>
      )}
      {recoveryMessage && (
        <RecoveryAlert
          title="Setup needs manual recovery"
          message={recoveryMessage}
          onRefresh={recheckRecovery}
          status={recovery.note}
        />
      )}
      {phase === 'complete' && (
        <Alert variant="success" isInline title="Setup completed">
          <p>
            Reboot the appliance to start the full service stack with the new accounts. It comes back locked, as after
            every start: sign in with the new administrator and enter the KeePassXC database password.
          </p>
          <p>
            Then copy the KeePassXC database to another device. It holds the only copy of every secret
            {encryptStorage ? ', and without its storage key nobody can read the pool after a failure of the system disk' : ''}
            . Use <strong>Download a copy</strong> on the Operations page of Cockpit.
          </p>
        </Alert>
      )}
      {phase === 'complete' && !capability && (
        <Alert variant="warning" isInline title="Reboot needs fresh authorization">
          <p>
            This page load has no reboot authorization for the completed job. Request reboot access to resume the
            authorized job, or reboot from the appliance console if browser authorization is unavailable.
          </p>
        </Alert>
      )}
      {phase === 'restarting' && (
        <Alert variant="info" isInline title="Reboot requested">
          This page will disconnect while the appliance restarts. <a href="/unlock/">Open the unlock page</a> once it is back.
        </Alert>
      )}
      <div className="nas-confirm-actions">
        {canReturn && (
          <Button variant="secondary" onClick={goToPrevStep} isDisabled={!actions.back}>
            Back
          </Button>
        )}
        {actions.submit && (
          <Button
            variant="primary"
            onClick={submit}
            isDisabled={Boolean(request || problem)}
            isLoading={request === 'submit'}
          >
            {actions.submit[request === 'submit' ? 1 : 0]}
          </Button>
        )}
        {actions.look && (
          <Button
            variant="secondary"
            onClick={setup.resume}
            isDisabled={Boolean(request)}
            isLoading={request === 'look'}
          >
            {actions.look[request === 'look' ? 1 : 0]}
          </Button>
        )}
        {actions.reboot && (
          <Button
            variant="primary"
            onClick={setup.reboot}
            isDisabled={Boolean(request)}
            isLoading={request === 'reboot'}
          >
            {request === 'reboot' ? 'Rebooting' : 'Reboot now'}
          </Button>
        )}
      </div>
    </div>
  );
};

export default ConfirmStep;
