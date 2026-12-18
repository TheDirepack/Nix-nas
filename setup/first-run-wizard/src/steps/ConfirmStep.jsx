import React from 'react';
import { Alert, Button, Checkbox, useWizardContext } from '@patternfly/react-core';
import { fetchJson } from '../http.js';
import { RecoveryAlert } from '../SetupNotice.jsx';
import { canRetryFailedJob, jobRecoveryMessage, planProblem, recheckOutcome } from '../setup-state.js';

const COMPLETE_STATUSES = new Set(['complete', 'complete-unverified']);
const TERMINAL_STATUSES = new Set([...COMPLETE_STATUSES, 'failed']);
const CAPABILITY_HEADER = 'X-NAS-Setup-Capability';

const validate = (administrator, keePassPassword, keePassPasswordConfirm, plan, allowDestructive) => {
  if (!administrator.username || !administrator.name || !administrator.email) {
    return 'Complete the administrator account details.';
  }
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(administrator.username)) {
    return 'Use a valid administrator username.';
  }
  if (![administrator.name, administrator.email].every((value) => !/[\r\n]/.test(value))) {
    return 'Administrator details must be single-line values.';
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(administrator.email)) {
    return 'Enter a valid administrator email address.';
  }
  if (!administrator.password || administrator.password !== administrator.confirm) {
    return 'Enter and confirm the administrator password.';
  }
  if (administrator.password.length < 12 || /[\r\n]/.test(administrator.password)) {
    return 'Use an administrator password with at least 12 single-line characters.';
  }
  if (!keePassPassword) {
    return 'Enter the KeePassXC database password.';
  }
  if (/[\r\n]/.test(keePassPassword)) {
    return 'KeePassXC database password must be a single line.';
  }
  if (keePassPassword !== keePassPasswordConfirm) {
    return 'Enter and confirm the KeePassXC database password.';
  }
  // Keep in sync with ValidateKeePassPasswordStrength in go/internal/setupconfig.
  if ([...keePassPassword].length < 16) {
    return 'Use a KeePassXC database password with at least 16 characters.';
  }
  if (new Set(keePassPassword).size < 6) {
    return 'Use at least 6 different characters in the KeePassXC database password.';
  }
  if (keePassPassword.toLowerCase() === administrator.password.toLowerCase()) {
    return 'The KeePassXC database password must differ from the administrator password.';
  }
  const blocked = planProblem(plan);
  if (blocked) return blocked;
  if (plan.requiresDestructiveConfirmation && !allowDestructive) {
    return 'Confirm the destructive storage creation on the Storage step.';
  }
  return '';
};

// Split the server-issued reboot capability out of a job document. The
// capability lives only in component state: it is never rendered, never
// persisted to browser storage, and never placed in URLs.
const splitJobDocument = (value) => {
  if (!value || typeof value !== 'object') return { job: null, capability: null };
  const { capability, ...job } = value;
  return {
    job: typeof job.status === 'string' ? job : null,
    capability: typeof capability === 'string' && capability ? capability : null,
  };
};

const ConfirmStep = ({
  administrator,
  keePassPassword,
  keePassPasswordConfirm,
  allowDestructive,
  encryptStorage,
  plan,
  planError,
  planSettled,
  onRefreshPlan,
}) => {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [job, setJob] = React.useState(null);
  const [capability, setCapability] = React.useState(null);
  const [pollingInterrupted, setPollingInterrupted] = React.useState(false);
  const [resuming, setResuming] = React.useState(false);
  const [resumeAttempted, setResumeAttempted] = React.useState(false);
  const [rebooting, setRebooting] = React.useState(false);
  const [rebootRequested, setRebootRequested] = React.useState(false);
  const [confirmPasswordReapply, setConfirmPasswordReapply] = React.useState(false);
  // A failed job document is a snapshot; only a plan fetched after the
  // operator's acknowledgement can clear its recovery requirement.
  const [pendingRecheck, setPendingRecheck] = React.useState(null);
  const [recoveryCleared, setRecoveryCleared] = React.useState(false);
  const [recheckStatus, setRecheckStatus] = React.useState('');
  const { goToPrevStep } = useWizardContext();

  const jobId = job?.jobId;
  const jobStatus = job?.status;
  const isComplete = COMPLETE_STATUSES.has(jobStatus);
  const isTerminal = TERMINAL_STATUSES.has(jobStatus);
  const recoveryMessage = recoveryCleared ? '' : jobRecoveryMessage(job);
  const retryAllowed = canRetryFailedJob(job, recoveryCleared);
  const rebootAuthorized = Boolean(capability) && isComplete;
  const problem = validate(
    administrator,
    keePassPassword,
    keePassPasswordConfirm,
    plan,
    allowDestructive,
  );

  const resume = React.useCallback(async () => {
    setResuming(true);
    setError('');
    try {
      const value = await fetchJson('api/first-start/resume', {
        method: 'POST',
        headers: { Accept: 'application/json' },
      });
      const { job: resumed, capability: resumedCapability } = splitJobDocument(value);
      if (!resumed) throw new Error('The setup service returned an unusable job document.');
      setJob(resumed);
      setCapability(resumedCapability);
    } catch (reason) {
      if (reason?.status === 404) {
        setJob(null);
        setCapability(null);
      } else {
        setError(String(reason));
      }
    } finally {
      setResuming(false);
      setResumeAttempted(true);
    }
  }, []);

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

  // Recover the authorized active job after a refresh without resubmitting.
  // This effect only resumes; destructive submission stays behind the button.
  React.useEffect(() => {
    if (job || resumeAttempted) return undefined;
    resume();
    return undefined;
  }, [job, resumeAttempted, resume]);

  React.useEffect(() => {
    if (!capability || !jobId || isTerminal) return undefined;
    let cancelled = false;
    let timer;
    let inFlight;
    let consecutiveFailures = 0;
    const poll = async () => {
      // A stalled request must not outlive the step: abort it on unmount and
      // after a deadline so a hung socket cannot block the next poll forever.
      const controller = new AbortController();
      inFlight = controller;
      const deadline = window.setTimeout(() => controller.abort(), 15000);
      try {
        const value = await fetchJson('api/first-start/job', {
          headers: { Accept: 'application/json', [CAPABILITY_HEADER]: capability },
          signal: controller.signal,
        });
        const { job: polled } = splitJobDocument(value);
        if (!cancelled && polled && polled.jobId === jobId) {
          setJob(polled);
          setPollingInterrupted(false);
          consecutiveFailures = 0;
        }
      } catch (_reason) {
        if (!cancelled) setPollingInterrupted(true);
        consecutiveFailures = Math.min(consecutiveFailures + 1, 4);
      } finally {
        window.clearTimeout(deadline);
        if (inFlight === controller) inFlight = undefined;
        if (!cancelled) {
          const delay = Math.min(30000, 2000 * 2 ** consecutiveFailures);
          timer = window.setTimeout(poll, delay);
        }
      }
    };
    timer = window.setTimeout(poll, 2000);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      inFlight?.abort();
    };
  }, [capability, jobId, isTerminal]);

  const submit = async () => {
    if (problem) {
      setError(problem);
      return;
    }
    setError('');
    setBusy(true);
    try {
      const value = await fetchJson('api/first-run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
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
        }),
      });
      const { job: submitted, capability: submittedCapability } = splitJobDocument(value);
      if (!submitted) throw new Error('The setup service returned an unusable job document.');
      setJob(submitted);
      setCapability(submittedCapability);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setBusy(false);
    }
  };

  const reboot = async () => {
    if (!capability) {
      setError('Reboot needs a fresh setup authorization. Request reboot access first.');
      return;
    }
    setRebooting(true);
    setError('');
    try {
      await fetchJson('api/reboot', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', [CAPABILITY_HEADER]: capability },
        body: JSON.stringify({}),
      });
      setRebootRequested(true);
    } catch (reason) {
      setError(String(reason));
    } finally {
      setRebooting(false);
    }
  };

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
          Devices:{' '}
          {Array.isArray(storage.devices)
            ? storage.devices
                .map((device) => {
                  const identity = (storage.deviceIdentities || []).find((item) => item.path === device);
                  return identity ? `${device} (${identity.size} sectors, disk sequence ${identity.diskSeq})` : device;
                })
                .join(' ')
            : ''}
        </li>
      </ul>
      {!job && problem && <Alert variant="warning" isInline title={problem} />}
      {error && <Alert variant="danger" isInline title={error} />}
      {pollingInterrupted && !isComplete && (
        <Alert variant="warning" isInline title="Reconnecting to setup progress">
          Protected services are restarting. This page will keep checking the existing setup job without
          resubmitting it.
        </Alert>
      )}
      {!job && resumeAttempted && !error && (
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
          <p>Reboot the appliance to start the full service stack with the new accounts.</p>
        </Alert>
      )}
      {jobStatus === 'complete-unverified' && (
        <Alert variant="warning" isInline title="Setup completed with unverified state">
          <p>
            The appliance reports completion, but the final state was not fully verified. Before rebooting,
            compare the reviewed plan against the reported result, then run the recovery checks in the operator
            manual. Reboot only when the completed state is confirmed.
          </p>
        </Alert>
      )}
      {isComplete && !rebootAuthorized && !rebootRequested && (
        <Alert variant="warning" isInline title="Reboot needs fresh authorization">
          <p>
            This page load has no reboot authorization for the completed job. Request reboot access to resume the
            authorized job, or reboot from the appliance console if browser authorization is unavailable.
          </p>
        </Alert>
      )}
      {isTerminal && (
        <pre id="wizard-job-document" style={{ display: 'none' }}>
          {JSON.stringify(job)}
        </pre>
      )}
      {rebootRequested && (
        <Alert variant="info" isInline title="Reboot requested">
          This page will disconnect while the appliance restarts.
        </Alert>
      )}
      <div className="nas-confirm-actions">
        <Button variant="secondary" onClick={goToPrevStep} isDisabled={busy || rebooting || rebootRequested}>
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
        {!job && resumeAttempted && (
          <Button variant="secondary" onClick={resume} isDisabled={busy || resuming} isLoading={resuming}>
            {resuming ? 'Checking for setup' : 'Check for running setup'}
          </Button>
        )}
        {retryAllowed && (
          <Button
            variant="primary"
            onClick={submit}
            isDisabled={busy || !confirmPasswordReapply}
            isLoading={busy}
          >
            {busy ? 'Retrying setup' : 'Retry setup'}
          </Button>
        )}
        {isComplete && !rebootAuthorized && !rebootRequested && (
          <Button variant="secondary" onClick={resume} isDisabled={resuming} isLoading={resuming}>
            {resuming ? 'Requesting access' : 'Request reboot access'}
          </Button>
        )}
        {isComplete && rebootAuthorized && (
          <Button
            variant="primary"
            onClick={reboot}
            isDisabled={rebooting || rebootRequested}
            isLoading={rebooting}
          >
            {rebooting ? 'Rebooting' : rebootRequested ? 'Reboot requested' : 'Reboot now'}
          </Button>
        )}
      </div>
    </div>
  );
};

export default ConfirmStep;
