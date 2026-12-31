import React, { useState } from 'react';
import { ApiError, apiJson, errorMessage, isRecord } from '../api';
import { parseSuccess } from '../parsers';
import type { Credentials } from './SecondFactorSetup';
import { opaqueRegister, parseKSF } from '../opaque';
import { passwordProblem } from '../passwordPolicy';
import { AuthFrame } from './AuthFrame';
import { AlertCircle } from 'lucide-react';
import { usePoW } from '../pow';
import { PoWCheck, heldButton } from './PoWCheck';
import { dropTicket } from '../recoveryTicket';
import { SetupAgreement, useSetupAgreement } from './SetupAgreement';

export function parseRegistration(value: unknown) {
  const v = value as Record<string, unknown> | null;
  if (!v || typeof v.registrationResponse !== 'string' || typeof v.registrationContext !== 'string') throw new Error('The server sent an unreadable answer.');
  return { registrationResponse: v.registrationResponse, registrationContext: v.registrationContext, ksf: parseKSF(v.ksf) };
}

/** A link's answer names the account it was for; the guided signup's does not. */
function parseRedeemed(value: unknown): string {
  parseSuccess(value);
  return isRecord(value) && typeof value.username === 'string' ? value.username : '';
}

/** What a new password doesn't bring back, for a link that carries no notice of its own. */
const resetNotice = 'Resetting your password restores access to sign-in, not to encrypted data. To open your encrypted data on a new device, use a trusted device or your Emergency Kit.';

/**
 * The page an activation or reset link opens, the guided signup's password step (the
 * onboarding grant) and a hosted recovery's new password (its ticket). Opening it spends nothing; only submitting the form redeems the token,
 * so a mail scanner that follows the link changes nothing. onInvalid replaces the message about a
 * link that is spent or too old. onActivated goes straight on to the
 * first sign-in with the password just chosen.
 */
export const AccountLinkView: React.FC<{ kind: 'activation' | 'reset' | 'onboarding_grant' | 'recovery_ticket'; token?: string; notice?: string; onDone?: () => void; onInvalid?: () => void; onActivated?: (credentials: Credentials) => void }> = ({
  kind, token = new URLSearchParams(window.location.search).get('token') ?? '', notice = kind === 'reset' ? resetNotice : undefined, onDone, onInvalid, onActivated,
}) => {
  const resets = kind === 'reset' || kind === 'recovery_ticket';
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  // Solved while the user chooses a password (pow.ts).
  const pow = usePoW(resets ? 'reset' : 'activate', Boolean(token) && !done);
  const agreement = useSetupAgreement(kind === 'activation' || kind === 'onboarding_grant' ? kind : null, token);
  const title = resets ? 'Choose a new password' : 'Choose your password';

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (pow.blocked || agreement.blocked) return;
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
      const username = await apiJson('/api/auth/opaque/register/finish', parseRedeemed, {
        method: 'POST', body: JSON.stringify({ authority, ...registration, ...agreement.body }),
        proof: pow.take,
      });
      if (kind === 'recovery_ticket') dropTicket();
      if (onDone) onDone();
      else if (onActivated && username) onActivated({ username, password });
      else setDone(true);
    } catch (err) {
      const invalid = err instanceof ApiError && err.code === 'invalid_link';
      if (invalid && onInvalid) return onInvalid();
      if (kind === 'recovery_ticket' && invalid) dropTicket();
      agreement.refused(err);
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
          <p className="ky-auth-note">{kind === 'activation' ? 'Sign in with your username and the password you just chose.' : 'You are signed out everywhere. Sign in with your new password.'}</p>
          <a className="ky-auth-submit" href="/">Sign in</a>
        </div>
      ) : !token ? (
        <div className="ky-auth-step"><h2>Missing link</h2><p className="ky-auth-note">Open the full link you were given.</p></div>
      ) : (
        <form onSubmit={submit} aria-busy={busy || pow.blocked}>
          <h2>{title}</h2>
          <p className="ky-auth-note">At least 12 characters. Your password never leaves this device. {resets ? 'Your second factor stays as it is.' : ''}</p>
          {notice && <p className="ky-auth-note">{notice}</p>}
          <div className="ky-auth-field">
            <label htmlFor="new-password">New password</label>
            <input id="new-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={12} autoFocus required />
          </div>
          <div className="ky-auth-field">
            <label htmlFor="confirm-password">Repeat password</label>
            <input id="confirm-password" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} minLength={12} required />
          </div>
          <SetupAgreement agreement={agreement} />
          <PoWCheck state={pow.state} onRetry={pow.retry} />
          <button type="submit" className="ky-auth-submit" disabled={busy || agreement.blocked} {...heldButton(pow.blocked)}>{resets ? 'Set new password' : kind === 'activation' ? 'Activate account' : 'Set password'}</button>
          {kind === 'recovery_ticket' && <a className="ky-auth-link" href="/" onClick={dropTicket}>Back to sign in</a>}
        </form>
      )}
    </AuthFrame>
  );
};
