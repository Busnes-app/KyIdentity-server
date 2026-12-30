import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { AlertCircle } from 'lucide-react';
import { apiJson, errorMessage, isRecord } from '../api';
import { parseBeginLogin, parseSuccess } from '../parsers';
import { usePoW } from '../pow';
import { getPasskeyAssertion, isPasskeySupported } from '../webauthn';
import { names } from '../brand';
import { keepTicket, keptTicket } from '../recoveryTicket';
import type { Ticket } from '../recoveryTicket';
import { AccountLinkView } from './AccountLinkView';
import { AuthFrame } from './AuthFrame';
import { PoWCheck, heldButton } from './PoWCheck';

function parseTicket(value: unknown): Ticket {
  if (!isRecord(value) || typeof value.ticket !== 'string' || !value.ticket || typeof value.notice !== 'string') throw new Error('The server sent an unreadable answer.');
  return { ticket: value.ticket, notice: value.notice };
}

function parseOptions(value: unknown) {
  return isRecord(value) ? { sms: value.sms === true, voice: value.voice === true } : { sms: false, voice: false };
}

const post = (path: string, body: object, proof?: () => Promise<string | null>) =>
  ({ path: '/api/auth/recovery/' + path, init: { method: 'POST', body: JSON.stringify(body), proof } });

function useRun() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = async (fn: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (err) {
      setError(errorMessage(err, fallback));
    } finally {
      setBusy(false);
    }
  };
  const alert = error && <div className="alert-box error" role="alert"><AlertCircle size={16} aria-hidden="true" /><span>{error}</span></div>;
  return { busy, run, alert };
}

/**
 * The hosted way back in: a link or code to the verified recovery contact, or a passkey, buys
 * a ticket, and the ticket sets a new password. The server's answer never says whether the
 * details match, so neither does this page.
 */
export function ForgotPassword({ address: typed, onBack }: { address: string; onBack: () => void }) {
  const { busy, run, alert } = useRun();
  const [address, setAddress] = useState(typed);
  const [kind, setKind] = useState<'email' | 'sms'>('email');
  const [contact, setContact] = useState('');
  const [code, setCode] = useState('');
  const [sent, setSent] = useState(false);
  const [ticket, setTicket] = useState<Ticket | null>(null);
  const [options, setOptions] = useState({ sms: false, voice: false });
  useEffect(() => {
    let live = true;
    void apiJson('/api/auth/recovery/options', parseOptions).then((o) => { if (live) setOptions(o); }).catch(() => {});
    return () => { live = false; };
  }, []);
  const startPoW = usePoW('forgot', !ticket && (!sent || options.voice), address);
  const codePoW = usePoW('recovery', sent && kind === 'sms' && !ticket);

  const start = (delivery: 'sms' | 'call') => run(async () => {
    const { path, init } = post('start', { address: address.trim(), kind, contact: contact.trim(), delivery }, startPoW.take);
    await apiJson(path, parseSuccess, init);
    setCode('');
    setSent(true);
  }, 'Could not ask for a reset.');

  const redeem = () => run(async () => {
    const { path, init } = post('redeem', { address: address.trim(), code: code.trim() }, codePoW.take);
    setTicket(keepTicket(await apiJson(path, parseTicket, init)));
  }, 'Could not check the code.');

  const passkey = () => run(async () => {
    if (!address.trim()) throw new Error('Enter the address you sign in with first.');
    const begin = post('passkey/begin', { address: address.trim() });
    const assertion = await getPasskeyAssertion(await apiJson(begin.path, parseBeginLogin, begin.init), undefined, 'required');
    const finish = post('passkey/finish', { address: address.trim(), ...assertion });
    setTicket(keepTicket(await apiJson(finish.path, parseTicket, finish.init)));
  }, 'Could not use this passkey.');

  const submit = (fn: () => Promise<void>) => (e: FormEvent) => { e.preventDefault(); void fn(); };

  if (ticket) return <AccountLinkView kind="recovery_ticket" token={ticket.ticket} notice={ticket.notice} />;

  if (sent && kind === 'email') return (
    <AuthFrame>
      <div className="ky-auth-step" role="status">
        <h2>Check your email</h2>
        <p className="ky-auth-note">If those details match, a link is on its way to {contact.trim()}. Open it within 15 minutes. It works once.</p>
        <p className="ky-auth-note">Nothing after a few minutes? Look in the spam folder, then check what you entered. If it still doesn’t arrive, try another recovery method.</p>
        <button type="button" className="secondary-btn" onClick={() => setSent(false)}>Check the details</button>
        <button type="button" className="ky-auth-link" onClick={onBack}>Back to sign in</button>
      </div>
    </AuthFrame>
  );

  if (sent) return (
    <AuthFrame>
      <form className="ky-auth-step" aria-busy={busy || codePoW.blocked} onSubmit={submit(async () => { if (!codePoW.blocked) await redeem(); })}>
        <h2>Enter your code</h2>
        <p className="ky-auth-note">If those details match, a 6-digit code is on its way to {contact.trim()}. It is valid for 5 minutes.</p>
        {alert}
        <div className="ky-auth-field">
          <label htmlFor="recovery-code">Code</label>
          <input id="recovery-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} autoFocus required />
        </div>
        <PoWCheck state={codePoW.state} onRetry={codePoW.retry} />
        <button type="submit" className="ky-auth-submit" disabled={busy} {...heldButton(codePoW.blocked)}>Continue</button>
        {options.voice && <>
          <p className="ky-auth-note">No text? Wait a minute, then ask for a call. One call a day is possible, and not in every country.</p>
          <PoWCheck id="ky-pow-call" state={startPoW.state} onRetry={startPoW.retry} action="ask for a call" />
          <button type="button" className="secondary-btn" disabled={busy} {...heldButton(startPoW.blocked, 'ky-pow-call')} onClick={() => { if (!startPoW.blocked) void start('call'); }}>Call this number instead</button>
        </>}
        <button type="button" className="secondary-btn" disabled={busy} onClick={() => setSent(false)}>Check the details</button>
        <button type="button" className="ky-auth-link" onClick={onBack}>Back to sign in</button>
      </form>
    </AuthFrame>
  );

  return (
    <AuthFrame>
      <form className="ky-auth-step" aria-busy={busy || startPoW.blocked} onSubmit={submit(async () => { if (!startPoW.blocked) await start('sms'); })}>
        <h2>Reset your password</h2>
        <p className="ky-auth-note">Enter the address you sign in with and the recovery contact you confirmed. If somebody invited you, enter the email address of the invitation in both fields.</p>
        {alert}
        <div className="ky-auth-field">
          <label htmlFor="recovery-address">Address you sign in with</label>
          <input id="recovery-address" type="text" autoComplete="username" autoCapitalize="none" spellCheck={false} maxLength={254} value={address} onChange={(e) => setAddress(e.target.value)} autoFocus required />
        </div>
        {options.sms && (
          <fieldset className="ky-auth-field">
            <legend>Recovery contact</legend>
            <label><input type="radio" name="recovery-kind" checked={kind === 'email'} onChange={() => setKind('email')} /> Email</label>
            <label><input type="radio" name="recovery-kind" checked={kind === 'sms'} onChange={() => setKind('sms')} /> Text message</label>
          </fieldset>
        )}
        <div className="ky-auth-field">
          <label htmlFor="recovery-contact">{kind === 'email' ? 'Recovery email' : 'Mobile number with country code'}</label>
          <input id="recovery-contact" type={kind === 'email' ? 'email' : 'tel'} autoComplete={kind === 'email' ? 'email' : 'tel'} maxLength={254} value={contact} onChange={(e) => setContact(e.target.value)} required />
        </div>
        <p className="ky-auth-note">We send at most three messages a day to one contact, one a minute.</p>
        <PoWCheck state={startPoW.state} onRetry={startPoW.retry} action="send the message" />
        <button type="submit" className="ky-auth-submit" disabled={busy} {...heldButton(startPoW.blocked)}>{kind === 'email' ? 'Send link' : 'Send code'}</button>
        {isPasskeySupported() && <>
          <button type="button" className="secondary-btn" disabled={busy} onClick={() => void passkey()}>Use a passkey instead</button>
          <p className="ky-auth-note">A passkey resets the password only of an account you signed up for yourself, not of one you were invited to.</p>
        </>}
        <button type="button" className="ky-auth-link" onClick={onBack}>Back to sign in</button>
      </form>
    </AuthFrame>
  );
}

/**
 * /recover, which the mailed link opens. Opening it spends nothing, so a mail scanner that
 * follows the link changes nothing: only Continue sends the token. Reloaded without a link, it
 * goes on with the ticket this tab already has.
 */
export function RecoverLink({ token }: { token: string }) {
  const { busy, run, alert } = useRun();
  const [ticket, setTicket] = useState<Ticket | null>(() => (token ? null : keptTicket()));
  const pow = usePoW('recovery', Boolean(token) && !ticket);
  const redeem = () => run(async () => {
    const { path, init } = post('redeem', { token }, pow.take);
    setTicket(keepTicket(await apiJson(path, parseTicket, init)));
  }, 'This link could not be used.');

  if (ticket) return <AccountLinkView kind="recovery_ticket" token={ticket.ticket} notice={ticket.notice} />;
  return (
    <AuthFrame>
      {token ? (
        <form className="ky-auth-step" aria-busy={busy || pow.blocked} onSubmit={(e) => { e.preventDefault(); if (!pow.blocked) void redeem(); }}>
          <h2>Reset your password</h2>
          <p className="ky-auth-note">Continue to choose a new password for {names.account}. Your link works once.</p>
          {alert}
          <PoWCheck state={pow.state} onRetry={pow.retry} />
          <button type="submit" className="ky-auth-submit" disabled={busy} {...heldButton(pow.blocked)}>Continue</button>
          <a className="ky-auth-link" href="/">Back to sign in</a>
        </form>
      ) : (
        <div className="ky-auth-step">
          <h2>Open your link again</h2>
          <p className="ky-auth-note">Open the full link from the email. If it no longer works, ask for a new one with “Forgot your password?” on the sign-in page.</p>
          <a className="ky-auth-submit" href="/">Go to sign-in</a>
        </div>
      )}
    </AuthFrame>
  );
}
