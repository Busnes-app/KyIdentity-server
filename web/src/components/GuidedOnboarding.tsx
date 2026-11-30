import { type FormEvent, useEffect, useState } from 'react';
import { apiJson, errorMessage, isSignedOut } from '../api';
import { AuthFrame } from './AuthFrame';

function parseSetup(value: unknown) {
  if (typeof value !== 'object' || value === null || !('state' in value) || value.state !== 'setting_up') {
    throw new Error('The setup response could not be read.');
  }
  return value.state;
}

export function GuidedOnboarding({ grant }: { grant: string }) {
  const [address, setAddress] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [state, setState] = useState<'checking' | 'form' | 'setting_up'>(grant ? 'form' : 'checking');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (grant) return;
    let active = true;
    apiJson('/api/onboarding/status', parseSetup).then(() => {
      if (active) setState('setting_up');
    }).catch((err: unknown) => {
      if (!active) return;
      if (!isSignedOut(err)) setError('Could not check your setup. Try signing in to resume below.');
      setState('form');
    });
    return () => { active = false; };
  }, [grant]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    if (grant && password !== confirm) {
      setError('The two passwords don’t match.');
      return;
    }
    setBusy(true);
    try {
      const endpoint = grant ? 'password' : 'resume';
      await apiJson(`/api/onboarding/${endpoint}`, parseSetup, {
        method: 'POST', body: JSON.stringify(grant ? { grant, password } : { address, password }),
      });
      setPassword('');
      setConfirm('');
      setState('setting_up');
    } catch (err) {
      setError(isSignedOut(err) ? 'Your setup could not be verified. Check your details or return to Zentri signup if your setup has expired.' : errorMessage(err, 'Could not save your setup. Try again.'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthFrame>
      {error && <p className="alert-box error" role="alert">{error}</p>}
      {state === 'checking' ? <p role="status">Checking your setup…</p> : state === 'setting_up' ? (
        <div className="ky-auth-step" role="status">
          <h2>Password saved</h2>
          <p className="ky-auth-note">Your trial hasn’t started. Before it can begin, verify a recovery contact, set up a passkey or KyAuth, and save your Emergency Kit.</p>
        </div>
      ) : (
        <form onSubmit={submit}>
          <h2>{grant ? 'Choose your Zentri password' : 'Resume Zentri setup'}</h2>
          {grant ? <p className="ky-auth-note">Use at least 12 characters. Your password stays with KyIdentity.</p> : (
            <div className="ky-auth-field">
              <label htmlFor="setup-address">Your new Zentri address</label>
              <input id="setup-address" type="email" autoComplete="username" value={address} onChange={(event) => setAddress(event.target.value)} maxLength={254} required />
            </div>
          )}
          <div className="ky-auth-field">
            <label htmlFor="setup-password">Password</label>
            <input id="setup-password" type="password" autoComplete={grant ? 'new-password' : 'current-password'} value={password} onChange={(event) => setPassword(event.target.value)} minLength={grant ? 12 : undefined} required />
          </div>
          {grant && <div className="ky-auth-field">
            <label htmlFor="setup-confirm">Repeat password</label>
            <input id="setup-confirm" type="password" autoComplete="new-password" value={confirm} onChange={(event) => setConfirm(event.target.value)} required />
          </div>}
          <button className="ky-auth-submit" disabled={busy}>{busy ? 'Checking…' : grant ? 'Set password' : 'Resume setup'}</button>
        </form>
      )}
    </AuthFrame>
  );
}
