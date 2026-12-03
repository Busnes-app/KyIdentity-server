import React, { useState } from 'react';
import { apiJson, errorMessage } from '../api';
import { parseSuccess } from '../parsers';
import { opaqueRegister, parseKSF } from '../opaque';
import { passwordProblem } from '../passwordPolicy';
import { AuthFrame } from './AuthFrame';
import { AlertCircle } from 'lucide-react';
import { usePoW } from '../pow';
import { PoWCheck, heldButton } from './PoWCheck';

export function parseRegistration(value: unknown) {
  const v = value as Record<string, unknown> | null;
  if (!v || typeof v.registrationResponse !== 'string' || typeof v.registrationContext !== 'string') throw new Error('The server sent an unreadable answer.');
  return { registrationResponse: v.registrationResponse, registrationContext: v.registrationContext, ksf: parseKSF(v.ksf) };
}

/**
 * The page an activation or reset link opens, and the guided signup's password step (the
 * onboarding grant). Opening it spends nothing; only submitting the form redeems the token,
 * so a mail scanner that follows the link changes nothing.
 */
export const AccountLinkView: React.FC<{ kind: 'activation' | 'reset' | 'onboarding_grant'; token?: string; onDone?: () => void }> = ({
  kind, token = new URLSearchParams(window.location.search).get('token') ?? '', onDone,
}) => {
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  // Solved while the user chooses a password (pow.ts).
  const pow = usePoW(kind === 'reset' ? 'reset' : 'activate', Boolean(token) && !done);
  const title = kind === 'reset' ? 'Choose a new password' : 'Choose your password';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pow.blocked) return;
    if (password !== confirm) { setError('The two passwords do not match.'); return; }
    const problem = passwordProblem(password);
    if (problem) { setError(problem); return; }
    setBusy(true);
    setError(null);
    try {
      // OPAQUE: the password stays in this browser; the server stores only a record it
      // cannot test guesses against.
      const authority = { kind, token };
      const registration = await opaqueRegister(password, (registrationRequest) =>
        apiJson('/api/auth/opaque/register/start', parseRegistration, { method: 'POST', body: JSON.stringify({ authority, registrationRequest }) }));
      await apiJson('/api/auth/opaque/register/finish', parseSuccess, {
        method: 'POST', body: JSON.stringify({ authority, ...registration }),
        proof: pow.take,
      });
      if (onDone) onDone(); else setDone(true);
    } catch (err) {
      setError(errorMessage(err, 'This link could not be used'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame>
      {error && <div className="alert-box error" role="alert"><AlertCircle size={16} aria-hidden="true" /><span>{error}</span></div>}
      {done ? (
        <div className="ky-auth-step">
          <h2>{kind === 'activation' ? 'Your account is ready' : 'Password changed'}</h2>
          <p className="ky-auth-note">{kind === 'activation' ? 'Sign in with your username and the password you just chose.' : 'Every other session was signed out. Sign in with your new password.'}</p>
          <a className="ky-auth-submit" href="/">Sign in</a>
        </div>
      ) : !token ? (
        <div className="ky-auth-step"><h2>Missing link</h2><p className="ky-auth-note">Open the full link you were given.</p></div>
      ) : (
        <form onSubmit={submit} aria-busy={busy || pow.blocked}>
          <h2>{title}</h2>
          <p className="ky-auth-note">At least 12 characters. Your password never leaves this device. {kind === 'reset' ? 'Your second factor stays as it is.' : ''}</p>
          <div className="ky-auth-field">
            <label htmlFor="new-password">New password</label>
            <input id="new-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} autoFocus required />
          </div>
          <div className="ky-auth-field">
            <label htmlFor="confirm-password">Repeat password</label>
            <input id="confirm-password" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} minLength={12} required />
          </div>
          <PoWCheck state={pow.state} onRetry={pow.retry} />
          <button type="submit" className="ky-auth-submit" disabled={busy} {...heldButton(pow.blocked)}>{kind === 'reset' ? 'Set new password' : kind === 'activation' ? 'Activate account' : 'Set password'}</button>
        </form>
      )}
    </AuthFrame>
  );
};
