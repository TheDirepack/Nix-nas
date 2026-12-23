import React from 'react';
import { Alert, Button, Checkbox, useWizardContext } from '@patternfly/react-core';
import { plannedDevice } from '../disks.js';
import { RecoveryAlert } from '../SetupNotice.jsx';
import { canRetryFailedJob, isTerminalJob, jobRecoveryMessage, planProblem, recheckOutcome } from '../setup-state.js';

const ConfirmStep = ({
  administrator,
  accountProblem,
  keePassPassword,
  allowDestructive,
  encryptStorage,
  plan,
  planError,
  planSettled,
  onRefreshPlan,
  setup,
}) => {
  const { job, authorized, error, busy, resuming, looked, interrupted, rebootRequested } = setup;
  const [confirmPasswordReapply, setConfirmPasswordReapply] = React.useState(false);
  // A failed job document is a snapshot; only a plan fetched after the
  // operator's acknowledgement can clear its recovery requirement.
  const [pendingRecheck, setPendingRecheck] = React.useState(null);
  const [recoveryCleared, setRecoveryCleared] = React.useState(false);
  const [recheckStatus, setRecheckStatus] = React.useState('');
  const { goToPrevStep } = useWizardContext();

  const jobId = job?.jobId;
  const jobStatus = job?.status;
  const isComplete = jobStatus === 'complete';
  const isTerminal = isTerminalJob(job);
  const recoveryMessage = recoveryCleared ? '' : jobRecoveryMessage(job);
  const retryAllowed = canRetryFailedJob(job, recoveryCleared);
  const problem =
    accountProblem ||
    planProblem(plan) ||
    (plan.requiresDestructiveConfirmation && !allowDestructive
      ? 'Confirm the destructive storage creation on the Storage step.'
      : '');

  React.useEffect(() => {
    if (!pendingRecheck || planSettled === pendingRecheck.settled) return;
    setPendingRecheck(null);
    setRecoveryCleared(!planError && plan?.status === 'ready');
    setRecheckStatus(recheckOutcome(plan, planError));
  }, [plan, planError, planSettled, pendingRecheck]);

  React.useEffect(() => {
    setRecoveryCleared(false);
    setRecheckStatus('');
  }, [jobId, jobStatus]);

  const recheckRecovery = () => {
    setRecheckStatus('Checking the setup state...');
    setPendingRecheck({ settled: planSettled });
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
      confirmPasswordReapply,
    });

  const storage = (plan && plan.storage) || {};
  return (
    <div>
      <p>
        Finishing setup applies the reviewed plan: it creates the storage,
        initializes the KeePassXC database and secrets, creates the configured
        accounts plus your administrator, and verifies the stack. The appliance
        reboots afterwards.
      </p>
      <ul>
        <li>Administrator: {administrator.username || '(unset)'}</li>
        <li>Pool: {storage.pool || '(plan pending)'}</li>
        <li>ZFS encryption: {encryptStorage ? 'Enabled' : 'Disabled'}</li>
        <li>
          Devices: {(storage.devices || []).map((device) => plannedDevice(storage, device)).join(', ') || '(none)'}
        </li>
      </ul>
      {!isComplete && (!job || retryAllowed) && problem && <Alert variant="warning" isInline title={problem} />}
      {error && <Alert variant="danger" isInline title={error} />}
      {interrupted && !isComplete && (
        <Alert variant="warning" isInline title="Reconnecting to setup progress">
          Protected services are restarting. This page will keep checking the existing setup job without
          resubmitting it.
        </Alert>
      )}
      {!job && looked && !error && (
        <Alert variant="info" isInline title="No running setup job">
          No active setup job was found for this session. Starting setup below is the only way to create one.
        </Alert>
      )}
      {job && !isComplete && (
        <Alert
          variant={jobStatus === 'failed' ? 'danger' : 'info'}
          isInline
          title={`Setup job ${jobId || ''}: ${jobStatus || 'starting'}`}
        >
          {job.message || job.error || 'The setup job is running. This can take several minutes.'}
        </Alert>
      )}
      {recoveryMessage && (
        <RecoveryAlert
          title="Setup needs manual recovery"
          message={recoveryMessage}
          onRefresh={recheckRecovery}
          status={recheckStatus}
        />
      )}
      {retryAllowed && (
        <Checkbox
          id="wizard-password-reapply"
          label="I understand retrying may reapply administrator and account passwords"
          isChecked={confirmPasswordReapply}
          onChange={(_event, checked) => setConfirmPasswordReapply(checked)}
        />
      )}
      {jobStatus === 'complete' && (
        <Alert variant="success" isInline title="Setup completed">
          <p>
            Reboot the appliance to start the full service stack with the new accounts. It comes back locked, as after
            every start: sign in with the new administrator and enter the KeePassXC database password.
          </p>
          <p>
            Then copy the KeePassXC database to another device. It holds the only copy of every secret
            {encryptStorage ? ', and without its storage key nobody can read the pool after a failure of the system disk' : ''}
            . The installation guide has the commands.
          </p>
        </Alert>
      )}
      {isComplete && !authorized && !rebootRequested && (
        <Alert variant="warning" isInline title="Reboot needs fresh authorization">
          <p>
            This page load has no reboot authorization for the completed job. Request reboot access to resume the
            authorized job, or reboot from the appliance console if browser authorization is unavailable.
          </p>
        </Alert>
      )}
      {rebootRequested && (
        <Alert variant="info" isInline title="Reboot requested">
          This page will disconnect while the appliance restarts.
        </Alert>
      )}
      <div className="nas-confirm-actions">
        <Button variant="secondary" onClick={goToPrevStep} isDisabled={busy || rebootRequested || (job && !isTerminal)}>
          Back
        </Button>
        {!job && (
          <Button
            variant="primary"
            onClick={submit}
            isDisabled={busy || resuming || Boolean(problem)}
            isLoading={busy}
          >
            {busy ? 'Starting setup' : 'Run setup'}
          </Button>
        )}
        {((!job && looked) || (job && !isTerminal && !authorized)) && (
          <Button variant="secondary" onClick={setup.resume} isDisabled={busy || resuming} isLoading={resuming}>
            {resuming ? 'Checking for setup' : 'Check for running setup'}
          </Button>
        )}
        {retryAllowed && (
          <Button
            variant="primary"
            onClick={submit}
            isDisabled={busy || !confirmPasswordReapply || Boolean(problem)}
            isLoading={busy}
          >
            {busy ? 'Retrying setup' : 'Retry setup'}
          </Button>
        )}
        {isComplete && !authorized && !rebootRequested && (
          <Button variant="secondary" onClick={setup.resume} isDisabled={resuming} isLoading={resuming}>
            {resuming ? 'Requesting access' : 'Request reboot access'}
          </Button>
        )}
        {isComplete && authorized && (
          <Button
            variant="primary"
            onClick={setup.reboot}
            isDisabled={busy || rebootRequested}
            isLoading={busy}
          >
            {busy ? 'Rebooting' : rebootRequested ? 'Reboot requested' : 'Reboot now'}
          </Button>
        )}
      </div>
    </div>
  );
};

export default ConfirmStep;
