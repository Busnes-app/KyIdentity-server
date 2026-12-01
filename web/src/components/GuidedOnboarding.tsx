import { useEffect, useState } from 'react';
import { apiJson, isSignedOut } from '../api';
import { AuthFrame } from './AuthFrame';

function parseSetup(value: unknown) {
  if (typeof value !== 'object' || value === null || !('state' in value) || value.state !== 'setting_up') {
    throw new Error('The setup response could not be read.');
  }
  return value.state;
}

// The password step is a placeholder for the OPAQUE client (PR 3). Nothing here sends a
// password, and the server never receives one.
export function GuidedOnboarding({ grant }: { grant: string }) {
  const [state, setState] = useState<'checking' | 'password' | 'setting_up' | 'expired'>(grant ? 'password' : 'checking');
  const [error, setError] = useState('');

  useEffect(() => {
    if (grant) return;
    let active = true;
    apiJson('/api/onboarding/status', parseSetup).then(() => {
      if (active) setState('setting_up');
    }).catch((err: unknown) => {
      if (!active) return;
      if (!isSignedOut(err)) setError('Could not check your setup. Try again.');
      setState('expired');
    });
    return () => { active = false; };
  }, [grant]);

  return (
    <AuthFrame>
      {error && <p className="alert-box error" role="alert">{error}</p>}
      {state === 'checking' && <p role="status">Checking your setup…</p>}
      {state === 'password' && (
        <div className="ky-auth-step">
          <h2>Set your password</h2>
          <p className="ky-auth-note">Your password never leaves this device. Password setup isn’t available yet, so your trial hasn’t started.</p>
        </div>
      )}
      {state === 'setting_up' && (
        <div className="ky-auth-step" role="status">
          <h2>Password saved</h2>
          <p className="ky-auth-note">Your trial hasn’t started. Before it can begin, verify a recovery contact, set up a passkey or KyAuth, and save your Emergency Kit.</p>
        </div>
      )}
      {state === 'expired' && (
        <div className="ky-auth-step">
          <h2>Setup link expired</h2>
          <p className="ky-auth-note">Return to Zentri signup to start again.</p>
        </div>
      )}
    </AuthFrame>
  );
}
