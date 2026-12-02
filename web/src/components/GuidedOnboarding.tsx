import { useEffect, useState } from 'react';
import { ApiError, apiJson } from '../api';
import { AuthFrame } from './AuthFrame';

export async function checkGuidedSetup(signal?: AbortSignal) {
  try {
    return await apiJson('/api/onboarding/status', parseSetup, { signal });
  } catch (err) {
    return err instanceof ApiError && err.status === 401 && err.code === 'invalid_setup'
      ? 'expired' : 'unavailable';
  }
}

function parseSetup(value: unknown) {
  if (typeof value !== 'object' || value === null || !('state' in value) || value.state !== 'setting_up') {
    throw new Error('The setup response could not be read.');
  }
  return value.state;
}

// The password step is a placeholder for the OPAQUE client (PR 3). Nothing here sends a
// password, and the server never receives one.
export function GuidedOnboarding({ grant }: { grant: string }) {
  const [state, setState] = useState<'checking' | Awaited<ReturnType<typeof checkGuidedSetup>>>('checking');

  useEffect(() => {
    if (grant || state !== 'checking') return;
    const request = new AbortController();
    void checkGuidedSetup(request.signal).then((next) => {
      if (!request.signal.aborted) setState(next);
    });
    return () => request.abort();
  }, [grant, state]);

  const step = grant ? 'password' : state;
  return (
    <AuthFrame>
      {step === 'checking' && <p role="status">Checking your setup…</p>}
      {step === 'unavailable' && (
        <div className="ky-auth-step">
          <h2 role="alert">Could not check your setup</h2>
          <p className="ky-auth-note">Try again in this tab to continue where you left off.</p>
          <button type="button" className="secondary-btn" onClick={() => setState('checking')}>Try again</button>
        </div>
      )}
      {step === 'password' && (
        <div className="ky-auth-step">
          <h2>Set your password</h2>
          <p className="ky-auth-note">Your password never leaves this device. Password setup isn’t available yet, so your trial hasn’t started.</p>
        </div>
      )}
      {step === 'setting_up' && (
        <div className="ky-auth-step" role="status">
          <h2>Password saved</h2>
          <p className="ky-auth-note">Your trial hasn’t started. Before it can begin, verify a recovery contact, set up a passkey or KyAuth, and save your Emergency Kit.</p>
        </div>
      )}
      {step === 'expired' && (
        <div className="ky-auth-step">
          <h2>Setup link expired</h2>
          <p className="ky-auth-note">Return to Zentri signup to start again.</p>
        </div>
      )}
    </AuthFrame>
  );
}
