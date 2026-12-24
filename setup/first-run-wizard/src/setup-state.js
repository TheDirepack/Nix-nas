// Presentation of first-start states reported by `nas-setup prepare-first-start`.
// The CLI decides whether submission may proceed and the API re-checks it;
// these helpers only choose what the wizard shows.

export const RECOVERY_STATUSES = new Set(['manual-recovery-required', 'journal-invalid']);
const SUBMITTABLE_STATUSES = new Set(['ready', 'complete']);

export const recoveryNotice = (plan) => {
  if (!plan || !RECOVERY_STATUSES.has(plan.status)) return null;
  return {
    title: plan.status === 'journal-invalid' ? 'Setup journal needs repair' : 'Setup needs manual recovery',
    message: plan.message || 'A previous setup attempt stopped at a step that needs manual recovery.',
  };
};

// Shown only when no job is tracked. A power loss leaves the journal "running"
// although nothing runs.
export const interruptedNotice = (plan) => {
  const journal = plan?.status === 'ready' ? plan.setupJournal : null;
  if (!journal || typeof journal !== 'object' || !journal.status || journal.status === 'complete') return null;
  const step = journal.step ? ` at ${journal.step}` : '';
  return {
    title: 'Previous setup attempt did not finish',
    message:
      `The setup journal stopped${step} (${journal.status}). Running setup resumes it; ` +
      'enter the same administrator and KeePassXC passwords as before. To start over with other answers, run ' +
      'sudo nas-setup abandon-first-run on the console; it refuses once storage or accounts were created.',
  };
};

export const isTerminalJob = (job) => job?.status === 'complete' || job?.status === 'failed';

export const planProblem = (plan) => {
  if (!plan) return 'The storage plan has not loaded yet.';
  if (plan.status === 'journal-invalid') {
    return 'Setup cannot start until the setup journal shown above is repaired.';
  }
  if (RECOVERY_STATUSES.has(plan.status)) {
    return 'Setup cannot start until the recovery shown above is acknowledged.';
  }
  if (!SUBMITTABLE_STATUSES.has(plan.status)) return plan.message || 'The setup plan is not ready.';
  if (!/^[0-9a-f]{64}$/.test(plan.planDigest || '')) return 'The storage plan has not loaded yet.';
  return '';
};

export const jobRecoveryMessage = (job) =>
  job?.status === 'failed' && job.manualRecovery?.required === true
    ? job.manualRecovery.message || 'Setup stopped at a step that needs manual recovery.'
    : '';

// Retry stays hidden while a failed job requires recovery, until a plan
// fetched after the operator's acknowledgement reports ready.
export const canRetryFailedJob = (job, recoveryCleared) =>
  job?.status === 'failed' && (recoveryCleared || !jobRecoveryMessage(job));

export const recheckOutcome = (plan, planError) => {
  if (planError) return `The setup state could not be checked: ${planError}`;
  if (plan?.status === 'ready') return '';
  return 'Recovery is still required. Acknowledge it in Cockpit or the CLI, then check again.';
};
