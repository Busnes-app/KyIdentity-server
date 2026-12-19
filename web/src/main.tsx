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
import { captureSeenReset } from './components/SeenHeadsReset';

const guided = window.location.pathname === '/onboarding';
const grant = guided ? new URLSearchParams(window.location.hash.slice(1)).get('grant') ?? '' : '';
if (guided && (window.location.hash || window.location.search)) {
  window.history.replaceState(null, '', '/onboarding');
}

// KyDrive's signed record reset arrives in the fragment; keep it out of the address bar (and of
// the app's hash routing) before anything renders.
captureSeenReset();

applyTheme(storedTheme());
void loadSuiteDefaultTheme();
if (!guided) watchForUpdate({ name: names.account });

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    {guided ? <GuidedOnboarding grant={grant} /> : <App />}
  </React.StrictMode>
);
