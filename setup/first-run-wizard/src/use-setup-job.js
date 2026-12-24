import React from 'react';
import { fetchJson } from './http.js';
import { isTerminalJob } from './setup-state.js';

const CAPABILITY_HEADER = 'X-NAS-Setup-Capability';
const POLL_MS = 2000;
const POLL_LIMIT_MS = 30000;
// The appliance forgets an authorization that is unused for 30 minutes.
const KEEP_ALIVE_MS = 5 * 60 * 1000;

// Split the server-issued capability out of a job document. The capability
// lives only in component state: it is never rendered, never persisted to
// browser storage, and never placed in URLs.
const splitJobDocument = (value) => {
  const { capability, ...job } = value && typeof value === 'object' ? value : {};
  if (typeof job.status !== 'string') throw new Error('The setup service returned an unusable job document.');
  return { job, capability: typeof capability === 'string' && capability ? capability : null };
};

// The setup job belongs to the whole wizard: leaving a step must not lose a
// job that is writing to disks.
export const useSetupJob = () => {
  const [{ job, capability }, setTracked] = React.useState({ job: null, capability: null });
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [resuming, setResuming] = React.useState(false);
  // True after the first answer about an earlier job.
  const [looked, setLooked] = React.useState(false);
  const [interrupted, setInterrupted] = React.useState(false);
  const [rebootRequested, setRebootRequested] = React.useState(false);
  const reclaimed = React.useRef(false);

  const jobId = job?.jobId;
  const status = job?.status;

  const resume = React.useCallback(async () => {
    setResuming(true);
    setError('');
    try {
      const value = await fetchJson('api/first-start/resume', {
        method: 'POST',
        headers: { Accept: 'application/json' },
      });
      setTracked(splitJobDocument(value));
      setInterrupted(false);
    } catch (reason) {
      if (reason?.status === 404) setTracked({ job: null, capability: null });
      else setError(reason.message);
    } finally {
      setResuming(false);
      setLooked(true);
    }
  }, []);

  // Recover a running job after a page load. This only resumes; starting setup
  // stays behind the button.
  React.useEffect(() => {
    resume();
  }, [resume]);

  React.useEffect(() => {
    if (!capability || !jobId || status === 'failed' || rebootRequested) return undefined;
    // A completed job is polled only to keep the reboot authorization alive.
    const interval = status === 'complete' ? KEEP_ALIVE_MS : POLL_MS;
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
        const { job: polled } = splitJobDocument(
          await fetchJson('api/first-start/job', {
            headers: { Accept: 'application/json', [CAPABILITY_HEADER]: capability },
            signal: controller.signal,
          }),
        );
        if (cancelled || polled.jobId !== jobId) return;
        setTracked({ job: polled, capability });
        setInterrupted(false);
        failures = 0;
      } catch (reason) {
        if (cancelled) return;
        if (reason?.status === 401) {
          // Expired, or another tab took the job over. Two open tabs would take
          // it from each other forever, so the second time the user must ask.
          setTracked((tracked) => ({ ...tracked, capability: null }));
          if (!reclaimed.current) {
            reclaimed.current = true;
            resume();
          }
          return;
        }
        setInterrupted(true);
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
  }, [capability, jobId, status, rebootRequested, resume]);

  const run = async (action) => {
    setError('');
    setBusy(true);
    try {
      await action();
    } catch (reason) {
      setError(reason.message);
    } finally {
      setBusy(false);
    }
  };

  const submit = (submission) =>
    run(async () => {
      const value = await fetchJson('api/first-run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(submission),
      });
      setTracked(splitJobDocument(value));
    });

  const reboot = () =>
    run(async () => {
      try {
        await fetchJson('api/reboot', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', [CAPABILITY_HEADER]: capability },
          body: JSON.stringify({}),
        });
      } catch (reason) {
        // An expired authorization offers the button that requests a new one.
        if (reason?.status === 401) setTracked({ job, capability: null });
        throw reason;
      }
      setRebootRequested(true);
    });

  return {
    job,
    running: Boolean(job) && !isTerminalJob(job),
    authorized: Boolean(capability),
    error,
    busy,
    resuming,
    looked,
    interrupted,
    rebootRequested,
    resume,
    submit,
    reboot,
  };
};
