import { jobRecoveryMessage, planProblem, recheckOutcome } from './setup-state.js';

// The one state of the setup job in the wizard. `phase` is what is known about
// the job; `request` is the call that is under way for the user.
//
//   searching   no answer yet about an earlier job
//   absent      no job exists
//   uncertain   a submission got no usable answer: setup may be running
//   running, failed, complete   the last job document
//   restarting  the appliance accepted the reboot
//
// The capability lives only here: it is never rendered, never persisted to
// browser storage, and never placed in URLs.
export const initialSetup = {
  phase: 'searching',
  request: null,
  job: null,
  capability: null,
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

export const splitJobDocument = (value) => {
  const { capability, ...job } = value && typeof value === 'object' ? value : {};
  if (!Object.hasOwn(PHASES, job.status)) {
    throw new Error('The setup service returned an unusable job document.');
  }
  return { job, capability: typeof capability === 'string' && capability ? capability : null };
};

const withJob = (state, job, capability) => {
  const same = state.job?.jobId === job.jobId && state.job?.status === job.status;
  return {
    ...state,
    phase: PHASES[job.status],
    job,
    capability,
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
    : { ...state, phase: 'uncertain', request: null, capability: null, error: message };

const rebootFailed = (state, { status, refused, message }) => ({
  ...state,
  request: null,
  // An expired authorization offers the button that requests a new one.
  capability: status === 401 ? null : state.capability,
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
      return { ...withJob(state, event.job, event.capability), request: null, error: '' };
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
      return state.job?.jobId === event.job.jobId && state.capability === event.capability
        ? withJob(state, event.job, event.capability)
        : state;
    case 'poll-failed':
      return { ...state, interrupted: true };
    case 'poll-refused':
      return state.capability === event.capability ? { ...state, capability: null } : state;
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

const LOOK_LABELS = {
  absent: ['Check for running setup', 'Checking for setup'],
  uncertain: ['Check for running setup', 'Checking for setup'],
  running: ['Check for running setup', 'Checking for setup'],
  complete: ['Request reboot access', 'Requesting access'],
};

// The buttons that the state offers.
export const setupActions = ({ phase, request, capability, recovery }) => {
  const recovering = recovery.step === 'required' || recovery.step === 'checking';
  const look = phase === 'absent' || phase === 'uncertain' || !capability ? LOOK_LABELS[phase] : undefined;
  return {
    back: !request && ['searching', 'absent', 'failed', 'complete'].includes(phase),
    submit:
      phase === 'searching' || phase === 'absent'
        ? ['Run setup', 'Starting setup']
        : phase === 'failed' && !recovering
          ? ['Retry setup', 'Retrying setup']
          : null,
    look: look || null,
    reboot: phase === 'complete' && Boolean(capability),
  };
};
