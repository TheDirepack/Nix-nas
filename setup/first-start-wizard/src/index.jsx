import React from 'react';
import { createRoot } from 'react-dom/client';
import "@patternfly/patternfly/patternfly.css";
import "@patternfly/patternfly/patternfly-addons.css";
import { Wizard, WizardStep } from '@patternfly/react-core';
import './wizard.css';
import AdminStep from './steps/AdminStep.jsx';
import StorageStep from './steps/StorageStep.jsx';
import ConfirmStep from './steps/ConfirmStep.jsx';
import SetupNotice from './SetupNotice.jsx';
import { fetchJson } from './http.js';
import { useSetupJob } from './use-setup-job.js';
import { submissionProblem } from './setup-machine.js';
import { accountErrors, firstError } from './validation.js';

// @patternfly/react-core 6.1.0 builds wizard steps exclusively from
// WizardStep children; the steps-array prop arrived in a later 6.x.
const emptyAdministrator = { username: '', name: '', email: '', password: '', confirm: '' };
const THEME_STORAGE_KEY = 'nas-setup-theme-preference';

const nameWizardToggleFromVisibleStep = (main) => {
  // PatternFly's mobile toggle hardcodes an aria-label over the current step text.
  main?.querySelector('button.pf-v6-c-wizard__toggle')?.removeAttribute('aria-label');
};

const readThemePreference = () => {
  try {
    const value = window.localStorage.getItem(THEME_STORAGE_KEY);
    return ['auto', 'light', 'dark'].includes(value) ? value : 'auto';
  } catch (_error) {
    return 'auto';
  }
};

const App = () => {
  const [administrator, setAdministrator] = React.useState(emptyAdministrator);
  const [keePassPassword, setKeePassPassword] = React.useState('');
  const [keePassPasswordConfirm, setKeePassPasswordConfirm] = React.useState('');
  const [allowDestructive, setAllowDestructive] = React.useState(false);
  const [encryptionChoice, setEncryptionChoice] = React.useState(true);
  const [theme, setTheme] = React.useState(readThemePreference);
  const [plan, setPlan] = React.useState(null);
  const [planError, setPlanError] = React.useState('');
  const [planRequest, setPlanRequest] = React.useState(0);

  const setup = useSetupJob();
  const { planAnswered } = setup;
  const { phase, job } = setup.state;
  const locked = ['running', 'uncertain', 'complete', 'restarting'].includes(phase);

  React.useEffect(() => {
    const media = window.matchMedia?.('(prefers-color-scheme: dark)');
    const applyTheme = () => {
      const isDark = theme === 'dark' || (theme === 'auto' && media?.matches);
      document.documentElement.classList.toggle('pf-v6-theme-dark', Boolean(isDark));
      document.documentElement.dataset.nasTheme = theme;
    };
    applyTheme();
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (_error) {
      // A restricted browser may not permit localStorage; the current page
      // still follows the selected theme for this session.
    }
    media?.addEventListener?.('change', applyTheme);
    return () => media?.removeEventListener?.('change', applyTheme);
  }, [theme]);

  const refreshPlan = React.useCallback(() => {
    // A refreshed plan can list different devices, so any prior destructive
    // confirmation no longer applies to it.
    setAllowDestructive(false);
    setPlanRequest((value) => value + 1);
  }, []);

  React.useEffect(() => {
    let cancelled = false;
    setPlan(null);
    setPlanError('');
    fetchJson('api/first-start', { headers: { Accept: 'application/json' } })
      .then((value) => {
        if (cancelled) return;
        setPlan(value);
        planAnswered(value, '');
      })
      .catch((reason) => {
        if (cancelled) return;
        setPlanError(reason.message);
        planAnswered(null, reason.message);
      });
    return () => {
      cancelled = true;
    };
  }, [planRequest, planAnswered]);

  // The appliance says what the journal of an unfinished run asks of the
  // passwords: fresh ones, those of that run, or none that could resume it.
  const passwordsBlocked = plan?.passwordMode === 'blocked';
  const errors = accountErrors(administrator, keePassPassword, keePassPasswordConfirm, {
    resumed: plan?.passwordMode === 'resume',
  });
  const accountProblem = firstError(errors);
  const storageProblem = submissionProblem({ plan, allowDestructive });
  // The appliance reports the choice when an earlier run, the build, or an
  // existing dataset has already made it.
  const fixedEncryption = plan?.storage?.encryption ?? null;
  const encryptStorage = fixedEncryption ?? encryptionChoice;

  return (
    <div className="nas-setup-shell">
      <header className="nas-setup-header">
        <div>
          <p className="nas-setup-eyebrow">NAS appliance</p>
          <h1 className="nas-setup-title">First-start setup</h1>
          <p className="nas-setup-subtitle">A guided setup for identity, storage, and recovery.</p>
        </div>
        <label className="nas-theme-control">
          <span>Appearance</span>
          <select
            value={theme}
            onChange={(event) => setTheme(event.target.value)}
            aria-label="Color theme"
          >
            <option value="auto">Browser setting</option>
            <option value="light">Light</option>
            <option value="dark">Dark</option>
          </select>
        </label>
      </header>
      <main className="nas-setup-main" ref={nameWizardToggleFromVisibleStep}>
        <SetupNotice plan={plan} idle={phase === 'absent'} onRefresh={refreshPlan} />
        <Wizard
          // A job found after a page load opens on the step that follows it.
          key={job ? 'job' : 'form'}
          startIndex={job ? 3 : 1}
          className="nas-setup-wizard"
          navAriaLabel="First-start setup steps"
          mainAriaLabel="First-start setup content"
          footer={{ isCancelHidden: true }}
        >
          <WizardStep
            id="wizard-admin"
            step={1}
            isDisabled={locked}
            name="Admin Account"
            footer={{ isCancelHidden: true, isNextDisabled: passwordsBlocked || Boolean(accountProblem) }}
          >
            <AdminStep
              errors={errors}
              administrator={administrator}
              onAdministrator={setAdministrator}
              keePassPassword={keePassPassword}
              onKeePassPassword={setKeePassPassword}
              keePassPasswordConfirm={keePassPasswordConfirm}
              onKeePassPasswordConfirm={setKeePassPasswordConfirm}
            />
          </WizardStep>
          <WizardStep
            id="wizard-storage"
            step={2}
            name="Storage"
            isDisabled={locked}
            footer={{ isCancelHidden: true, isNextDisabled: Boolean(storageProblem) }}
          >
            <StorageStep
              plan={plan}
              planError={planError}
              allowDestructive={allowDestructive}
              onAllowDestructive={setAllowDestructive}
              encryptStorage={encryptStorage}
              fixedEncryption={fixedEncryption}
              onEncryptStorage={setEncryptionChoice}
              onCreated={(value) => {
                setAllowDestructive(false);
                setPlan(value);
              }}
              onRefresh={refreshPlan}
            />
          </WizardStep>
          <WizardStep
            id="wizard-confirm"
            step={3}
            name="Confirm and Reboot"
            isDisabled={!job && Boolean(accountProblem || storageProblem)}
            footer={<></>}
          >
            <ConfirmStep
              administrator={administrator}
              accountProblem={accountProblem}
              keePassPassword={keePassPassword}
              allowDestructive={allowDestructive}
              encryptStorage={encryptStorage}
              plan={plan}
              onRefreshPlan={refreshPlan}
              setup={setup}
            />
          </WizardStep>
        </Wizard>
      </main>
    </div>
  );
};

createRoot(document.getElementById('root')).render(<App />);
