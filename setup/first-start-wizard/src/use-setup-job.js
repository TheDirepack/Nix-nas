import React from 'react';
import { fetchJson } from './http.js';
import { initialSetup, setupReducer, jobDocument } from './setup-machine.js';

const POLL_MS = 2000;
const POLL_LIMIT_MS = 30000;

// The setup job belongs to the whole wizard: leaving a step must not lose a
// job that is writing to disks.
export const useSetupJob = () => {
  const [state, dispatch] = React.useReducer(setupReducer, initialSetup);
  const { phase } = state;
  const jobId = state.job?.jobId;

  const resume = React.useCallback(async () => {
    dispatch({ type: 'request', request: 'look' });
    try {
      const value = await fetchJson('api/first-start/job', { headers: { Accept: 'application/json' } });
      dispatch({ type: 'found', job: jobDocument(value) });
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
    if (!jobId || phase !== 'running') return undefined;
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
        const job = jobDocument(
          await fetchJson('api/first-start/job', { headers: { Accept: 'application/json' }, signal: controller.signal }),
        );
        if (cancelled) return;
        dispatch({ type: 'polled', job });
        failures = 0;
      } catch (_error) {
        if (cancelled) return;
        dispatch({ type: 'poll-failed' });
        failures = Math.min(failures + 1, 4);
      } finally {
        window.clearTimeout(deadline);
        if (inFlight === controller) inFlight = undefined;
        if (!cancelled) timer = window.setTimeout(poll, Math.min(POLL_LIMIT_MS, POLL_MS * 2 ** failures));
      }
    };
    timer = window.setTimeout(poll, POLL_MS);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      inFlight?.abort();
    };
  }, [jobId, phase]);

  const submit = async (submission) => {
    dispatch({ type: 'request', request: 'submit' });
    try {
      const value = await fetchJson('api/first-start/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(submission),
      });
      dispatch({ type: 'found', job: jobDocument(value) });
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
      await fetchJson('api/reboot', { method: 'POST' });
      dispatch({ type: 'reboot-accepted' });
    } catch (reason) {
      dispatch({
        type: 'reboot-failed',
        refused: reason.refused === true,
        message: reason.message,
      });
    }
  };

  const recheck = () => dispatch({ type: 'recheck' });
  const planAnswered = React.useCallback((plan, error) => dispatch({ type: 'plan', plan, error }), []);

  return { state, resume, submit, reboot, recheck, planAnswered };
};
