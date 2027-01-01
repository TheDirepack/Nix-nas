import { jobRecoveryMessage, planProblem, recheckOutcome } from './setup-state.js';

// The one state of the setup job in the wizard. `phase` is what is known about
// the job; `request` is the call that is under way for the user.
//
//   searching   no answer yet about an earlier job
//   absent      no job exists
//   uncertain   a submission got no usable answer: setup may be running
//   running, failed, complete   the last job document
//   restarting  the appliance accepted the reboot
export const initialSetup = {
  phase: 'searching',
  request: null,
  job: null,
  error: '',
  interrupted: false,
  // none, required, checking or cleared. A failed job document is a snapshot;
  // only a plan fetched after the operator's acknowledgement clears it.
  recovery: { step: 'none', note: '' },
};

const PHASES = {
  submitted: 'running',
  pending: 'running',
  running: 'running',
  failed: 'failed',
  complete: 'complete',
};

export const jobDocument = (value) => {
  if (!value || typeof value !== 'object' || !Object.hasOwn(PHASES, value.status)) {
    throw new Error('The setup service returned an unusable job document.');
  }
  return value;
};

const withJob = (state, job) => {
  const same = state.job?.jobId === job.jobId && state.job?.status === job.status;
  return {
    ...state,
    phase: PHASES[job.status],
    job,
    interrupted: false,
    recovery: same ? state.recovery : { step: jobRecoveryMessage(job) ? 'required' : 'none', note: '' },
  };
};

const lookFailed = (state, { status, message }) => {
  if (status === 404) return { ...initialSetup, phase: 'absent' };
  const phase = state.phase === 'searching' ? 'absent' : state.phase;
  return { ...state, phase, request: null, error: message };
};

const submitFailed = (state, { refused, message }) =>
  refused
    ? { ...state, request: null, error: message }
    : { ...state, phase: 'uncertain', request: null, error: message };

const rebootFailed = (state, { refused, message }) => ({
  ...state,
  request: null,
  error: refused
    ? message
    : `The reboot request got no answer. If the appliance does not restart, request it again. ${message}`,
});

export const setupReducer = (state, event) => {
  // Nothing that arrives late may take back an accepted reboot.
  if (state.phase === 'restarting') return state;
  switch (event.type) {
    case 'request':
      return state.request ? state : { ...state, request: event.request, error: '' };
    case 'found':
      return { ...withJob(state, event.job), request: null, error: '' };
    case 'look-failed':
      return lookFailed(state, event);
    case 'submit-failed':
      return submitFailed(state, event);
    case 'reboot-failed':
      return rebootFailed(state, event);
    case 'reboot-accepted':
      return { ...state, phase: 'restarting', request: null };
    case 'polled':
      // A poll can answer after another job replaced the one it asked about.
      return state.job?.jobId === event.job.jobId ? withJob(state, event.job) : state;
    case 'poll-failed':
      return { ...state, interrupted: true };
    case 'recheck':
      return { ...state, recovery: { step: 'checking', note: 'Checking the setup state...' } };
    case 'plan':
      if (state.recovery.step !== 'checking') return state;
      return {
        ...state,
        recovery: {
          step: !event.error && event.plan?.status === 'ready' ? 'cleared' : 'required',
          note: recheckOutcome(event.plan, event.error),
        },
      };
    default:
      throw new Error(`Unknown setup event ${event.type}`);
  }
};

// Why setup cannot be submitted with the entered values.
export const submissionProblem = ({ accountProblem, plan, allowDestructive }) =>
  accountProblem ||
  planProblem(plan) ||
  (plan.requiresDestructiveConfirmation && !allowDestructive
    ? 'Confirm the destructive storage creation on the Storage step.'
    : '');

// The buttons that the state offers.
export const setupActions = ({ phase, request, recovery }) => {
  const recovering = recovery.step === 'required' || recovery.step === 'checking';
  return {
    back: !request && ['searching', 'absent', 'failed'].includes(phase),
    submit:
      phase === 'searching' || phase === 'absent'
        ? ['Run setup', 'Starting setup']
        : phase === 'failed' && !recovering
          ? ['Retry setup', 'Retrying setup']
          : null,
    look: phase === 'absent' || phase === 'uncertain' ? ['Check for running setup', 'Checking for setup'] : null,
    reboot: phase === 'complete',
  };
};
