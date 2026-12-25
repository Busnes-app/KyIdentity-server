import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import { GuidedOnboarding } from './components/GuidedOnboarding';
import './index.css';
import './ky-ui/tokens.css';
import './ky-ui/navigation.css';
import './ky-ui/appearance.css';
import './ky-ui/appearance-themes.css';
import './ky-ui/shell.css';
import { applyTheme, loadSuiteDefaultTheme, storedTheme } from './theme';
import { watchForUpdate } from './ky-ui/update.js';
import { names } from './brand';
import { RecoverLink } from './components/ForgotPassword';
import { captureSeenReset } from './components/SeenHeadsReset';

// Both pages take a secret from the fragment: read it, then clear the address bar.
const guided = window.location.pathname === '/onboarding';
const recovering = window.location.pathname === '/recover';
const fragment = new URLSearchParams(guided || recovering ? window.location.hash.slice(1) : '');
if ((guided || recovering) && (window.location.hash || window.location.search)) {
  window.history.replaceState(null, '', window.location.pathname);
}

// KyDrive's signed record reset arrives in the fragment; keep it out of the address bar (and of
// the app's hash routing) before anything renders.
captureSeenReset();

applyTheme(storedTheme());
void loadSuiteDefaultTheme();
if (!guided && !recovering) watchForUpdate({ name: names.account });

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    {guided ? <GuidedOnboarding grant={fragment.get('grant') ?? ''} /> : recovering ? <RecoverLink token={fragment.get('token') ?? ''} /> : <App />}
  </React.StrictMode>
);
