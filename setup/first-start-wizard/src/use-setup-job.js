import React from 'react';
import { fetchJson } from './http.js';
import { initialSetup, setupReducer, splitJobDocument } from './setup-machine.js';

const CAPABILITY_HEADER = 'X-NAS-Setup-Capability';
const POLL_MS = 2000;
const POLL_LIMIT_MS = 30000;
// The appliance forgets an authorization that is unused for 30 minutes.
const KEEP_ALIVE_MS = 5 * 60 * 1000;

// The setup job belongs to the whole wizard: leaving a step must not lose a
// job that is writing to disks.
export const useSetupJob = () => {
  const [state, dispatch] = React.useReducer(setupReducer, initialSetup);
  const reclaimed = React.useRef(false);
  const { phase, capability } = state;
  const jobId = state.job?.jobId;

  const resume = React.useCallback(async () => {
    dispatch({ type: 'request', request: 'look' });
    try {
      const value = await fetchJson('api/first-start/resume', {
        method: 'POST',
        headers: { Accept: 'application/json' },
      });
      dispatch({ type: 'found', ...splitJobDocument(value) });
    } catch (reason) {
      dispatch({ type: 'look-failed', status: reason.status, message: reason.message });
    }
  }, []);

  // Recover a running job after a page load. This only resumes; starting setup
  // stays behind the button.
  React.useEffect(() => {
    resume();
  }, [resume]);

  React.useEffect(() => {
    if (!capability || !jobId || (phase !== 'running' && phase !== 'complete')) return undefined;
    // A completed job is polled only to keep the reboot authorization alive.
    const interval = phase === 'complete' ? KEEP_ALIVE_MS : POLL_MS;
    let cancelled = false;
    let timer;
    let inFlight;
    let failures = 0;
    const poll = async () => {
      // A stalled request must not block the next poll forever.
      const controller = new AbortController();
      inFlight = controller;
      const deadline = window.setTimeout(() => controller.abort(), 15000);
      try {
        const { job } = splitJobDocument(
          await fetchJson('api/first-start/job', {
            headers: { Accept: 'application/json', [CAPABILITY_HEADER]: capability },
            signal: controller.signal,
          }),
        );
        if (cancelled) return;
        dispatch({ type: 'polled', job, capability });
        failures = 0;
      } catch (reason) {
        if (cancelled) return;
        if (reason?.status === 401) {
          // Expired, or another tab took the job over. Two open tabs would take
          // it from each other forever, so the second time the user must ask.
          dispatch({ type: 'poll-refused', capability });
          if (!reclaimed.current) {
            reclaimed.current = true;
            resume();
          }
          return;
        }
        dispatch({ type: 'poll-failed' });
        failures = Math.min(failures + 1, 4);
      } finally {
        window.clearTimeout(deadline);
        if (inFlight === controller) inFlight = undefined;
        if (!cancelled) timer = window.setTimeout(poll, Math.max(interval, Math.min(POLL_LIMIT_MS, POLL_MS * 2 ** failures)));
      }
    };
    timer = window.setTimeout(poll, interval);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      inFlight?.abort();
    };
  }, [capability, jobId, phase, resume]);

  const submit = async (submission) => {
    dispatch({ type: 'request', request: 'submit' });
    try {
      const value = await fetchJson('api/first-start/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(submission),
      });
      dispatch({ type: 'found', ...splitJobDocument(value) });
    } catch (reason) {
      const refused = reason.refused === true;
      dispatch({ type: 'submit-failed', refused, message: reason.message });
      // Setup may have started. Only the appliance knows; never submit twice.
      if (!refused) await resume();
    }
  };

  const reboot = async () => {
    dispatch({ type: 'request', request: 'reboot' });
    try {
      await fetchJson('api/reboot', {
        method: 'POST',
        headers: { [CAPABILITY_HEADER]: capability },
      });
      dispatch({ type: 'reboot-accepted' });
    } catch (reason) {
      dispatch({
        type: 'reboot-failed',
        status: reason.status,
        refused: reason.refused === true,
        message: reason.message,
      });
    }
  };

  const recheck = () => dispatch({ type: 'recheck' });
  const planAnswered = React.useCallback((plan, error) => dispatch({ type: 'plan', plan, error }), []);

  return { state, resume, submit, reboot, recheck, planAnswered };
};
