import React, { useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { AlertCircle } from 'lucide-react';
import { ApiError, apiJson, errorMessage } from '../api';
import { parseBeginRegistration, parseDevices, parsePairingToken, parseRecoveryCodes, parseSuccess, parseTOTPSetup, type PairingToken, type TOTPSetup } from '../parsers';
import { parseStepUpMethods, verifyStepUp } from '../stepUp';
import { createPasskey, isPasskeySupported } from '../webauthn';
import { pairedSince } from '../pairing';
import type { User } from '../types';
import { names } from '../brand';
import { AuthFrame } from './AuthFrame';
import { PairingView, copyPairingValue } from './GuidedOnboarding';
import { isCancelled, useStepUp } from './StepUpPrompt';

/** What the person typed a moment ago, held in memory only, so one sign-in is typed once. */
export interface Credentials { username: string; password: string }

const drawCode = (el: HTMLCanvasElement | null, text: string) => {
  if (el && text) void QRCode.toCanvas(el, text, { width: 220, margin: 4 });
};

type View = { at: 'choose' } | { at: 'pair'; token: PairingToken; before: Set<string>; startedAt: number }
  | { at: 'totp'; setup: TOTPSetup; grant: string } | { at: 'codes'; codes: string[] } | { at: 'ready' };

/**
 * The second factor of somebody who has none yet: an invited member's first sign-in, or a
 * session the server restricts to setting one up. The session stays as it is; once a factor
 * exists, onReady ends it and signs in again with the new factor, which the server requires.
 */
export const SecondFactorSetup: React.FC<{
  user: User;
  credentials: Credentials | null;
  onReady: () => Promise<boolean>;
  onSignOut: () => void;
  /** Offered while the account may still go without a second factor. */
  onSkip?: () => void;
}> = ({ user, credentials, onReady, onSignOut, onSkip }) => {
  const enrollment = user.enrollment;
  const allowed = (method: string) => Boolean(enrollment?.allowedMethods.includes(method));
  const { requestGrant, stepUpPrompt } = useStepUp();
  const [view, setView] = useState<View>({ at: 'choose' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [expired, setExpired] = useState(false);
  const [code, setCode] = useState('');
  const [copied, setCopied] = useState(false);
  const leaving = useRef(new AbortController());
  const refused = useRef(false);
  const finishing = useRef(false);
  useEffect(() => {
    const controller = leaving.current = new AbortController();
    return () => controller.abort();
  }, []);

  const run = async (fn: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (err) {
      if (!isCancelled(err)) setError(errorMessage(err, fallback));
    } finally {
      setBusy(false);
    }
  };

  // The server decides what proves the person: with no factor yet that is the password alone,
  // which was just typed. Anything more (a recovery code, an older factor) is asked for.
  const grantFor = async (reason: string, operation: string) => {
    if (credentials && !refused.current) {
      const methods = await apiJson('/api/auth/step-up/methods?operation=' + encodeURIComponent(operation), parseStepUpMethods);
      if (methods.length === 0) {
        try {
          return await verifyStepUp({ password: credentials.password, code: '', method: '', operation }, leaving.current.signal, () => {});
        } catch (err) {
          // A password typed before a passkey sign-in need not be this account's: ask for it.
          if (!(err instanceof ApiError && err.code === 'invalid_credentials')) throw err;
          refused.current = true;
        }
      }
    }
    return requestGrant(reason, operation);
  };

  const finish = async () => {
    if (finishing.current) return;
    finishing.current = true;
    setView({ at: 'ready' });
    try {
      if (!(await onReady())) throw new Error('The server could not be reached. Check the connection, then continue.');
    } finally {
      finishing.current = false;
    }
  };

  const passkey = () => run(async () => {
    const stepUpToken = await grantFor('Set up a passkey for this account.', 'POST /api/user/passkeys/register/finish');
    const begun = await apiJson('/api/user/passkeys/register/begin', parseBeginRegistration, { method: 'POST', stepUpToken, body: JSON.stringify({ name: 'Passkey' }) });
    const finished = await createPasskey(begun);
    await apiJson('/api/user/passkeys/register/finish', parseSuccess, { method: 'POST', stepUpToken, body: JSON.stringify({ ...finished, name: 'Passkey' }) });
    await finish();
  }, 'Could not set up the passkey.');

  const pair = () => run(async () => {
    const before = new Set((await apiJson('/api/user/devices', parseDevices)).map((dev) => dev.id));
    const stepUpToken = await grantFor(`Pair ${names.auth} with this account.`, 'POST /api/user/devices/pairing-token');
    const startedAt = Date.now();
    const token = await apiJson('/api/user/devices/pairing-token', parsePairingToken, { method: 'POST', stepUpToken, body: JSON.stringify({ signOn: false }) });
    setExpired(false);
    setView({ at: 'pair', token, before, startedAt });
  }, 'Could not start pairing.');

  const totp = () => run(async () => {
    const grant = await grantFor('Set up a code app for this account.', 'POST /api/user/mfa/totp/enable');
    const setup = await apiJson('/api/user/mfa/totp/setup', parseTOTPSetup, { method: 'POST', stepUpToken: grant });
    setCode('');
    setView({ at: 'totp', setup, grant });
  }, 'Could not start the code app.');

  const enableTotp = (setup: TOTPSetup, grant: string) => run(async () => {
    const codes = await apiJson('/api/user/mfa/totp/enable', parseRecoveryCodes, {
      method: 'POST', stepUpToken: grant, body: JSON.stringify({ secret: setup.secret, code: code.trim() }),
    });
    setCode('');
    setView({ at: 'codes', codes });
  }, 'That code did not work.');

  const confirmCodes = () => run(async () => {
    await apiJson('/api/user/recovery-codes/confirm', parseSuccess, { method: 'POST', body: JSON.stringify({ code: code.trim() }) });
    await finish();
  }, 'Could not check the code.');

  // The phone tells the server, not this page: ask until it has paired or the code runs out.
  useEffect(() => {
    if (view.at !== 'pair') return;
    let live = true;
    const timer = setInterval(async () => {
      if (Date.now() >= view.token.expiresAt) setExpired(true);
      // One more look after the end: the phone may have used the code in its last seconds.
      if (Date.now() >= view.token.expiresAt + 5000) clearInterval(timer);
      try {
        const devices = await apiJson('/api/user/devices', parseDevices);
        if (!live || !pairedSince(devices, view.before, view.startedAt)) return;
        live = false;
        clearInterval(timer);
        void run(finish, 'Could not continue.');
      } catch {
        // The code stays on screen; the next look may get through.
      }
    }, 2000);
    return () => { live = false; clearInterval(timer); };
  }, [view]);

  const checkPaired = () => run(async () => {
    if (view.at !== 'pair') return;
    const devices = await apiJson('/api/user/devices', parseDevices);
    // A phone that cannot be notified still counts: its owner opens the app to approve.
    if (!pairedSince(devices, view.before, view.startedAt) && !devices.some((dev) => dev.isMfaApprover && !view.before.has(dev.id))) {
      throw new Error(`${names.auth} has not paired yet. Finish pairing on the phone, then try again.`);
    }
    await finish();
  }, 'Could not check the phone.');

  const pairQR = (el: HTMLCanvasElement | null) => drawCode(el, view.at === 'pair' ? view.token.qrPayload : '');
  const totpQR = (el: HTMLCanvasElement | null) => drawCode(el, view.at === 'totp' ? view.setup.uri : '');
  const back = () => { setError(''); setView({ at: 'choose' }); };
  const usable = [allowed('webauthn') && isPasskeySupported(), allowed('push'), allowed('totp')].some(Boolean);

  return (
    <AuthFrame>
      <div className="ky-auth-step" aria-busy={busy}>
        {view.at === 'choose' && <h2>{enrollment?.enrolled ? 'Confirm your second factor' : 'Add a second factor'}</h2>}
        {view.at === 'pair' && <h2>Pair {names.auth}</h2>}
        {view.at === 'totp' && <h2>Set up your code app</h2>}
        {view.at === 'codes' && <h2>Save your recovery codes</h2>}
        {view.at === 'ready' && <h2>Signing you in again</h2>}
        {error && <div className="alert-box error" role="alert"><AlertCircle size={16} aria-hidden="true" /><span>{error}</span></div>}

        {view.at === 'choose' && <>
          {enrollment?.enrolled ? <>
            <p className="ky-auth-note">This account already has one. Sign in with it to open your apps. If you no longer have it, set up another below.</p>
            <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void run(finish, 'Could not continue.')}>Sign in with it</button>
          </> : <p className="ky-auth-note">It protects your account if somebody learns your password. Choose one, use it once to sign in, and your apps open.</p>}
          {allowed('webauthn') && isPasskeySupported() && <button type="button" className={enrollment?.enrolled ? 'secondary-btn' : 'ky-auth-submit'} disabled={busy} onClick={() => void passkey()}>Use a passkey</button>}
          {allowed('push') && <button type="button" className="secondary-btn" disabled={busy} onClick={() => void pair()}>Use {names.auth}</button>}
          {allowed('totp') && <button type="button" className="secondary-btn" disabled={busy} onClick={() => void totp()}>Use a code app</button>}
          {!usable && <p role="alert">This browser cannot use passkeys, and your organisation asks for one. Open this page in a browser with passkey support.</p>}
          {onSkip && <button type="button" className="ky-auth-link" disabled={busy} onClick={onSkip}>Not now</button>}
          <p className="ky-auth-note">You are signed in as <strong>{user.username}</strong>.</p>
          <button type="button" className="ky-auth-link" disabled={busy} onClick={onSignOut}>Sign out</button>
        </>}

        {view.at === 'pair' && (expired ? <>
          <p className="ky-auth-note" role="status">This pairing code has expired.</p>
          <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void pair()}>Show a new code</button>
          <button type="button" className="secondary-btn" disabled={busy} onClick={back}>Back</button>
        </> : <>
          <p className="ky-auth-note">Install {names.auth} on your phone first. The code works for a minute and a half.</p>
          <PairingView pin={view.token.pinCode} userId={user.id} serverUrl={window.location.origin} drawQR={pairQR} busy={busy} onApprove={() => void checkPaired()} onBack={back} />
        </>)}

        {view.at === 'totp' && (
          <form className="ky-auth-step" onSubmit={(e) => { e.preventDefault(); void enableTotp(view.setup, view.grant); }}>
            <p className="ky-auth-note">Scan this in your code app, then enter the six digits it shows.</p>
            <div className="ky-auth-qr"><canvas ref={totpQR} aria-label="Code app set-up code" /></div>
            <p className="ky-auth-note">Can’t scan? Type this key into the app: <code>{view.setup.secret}</code></p>
            <div className="ky-auth-field">
              <label htmlFor="factor-code">Six-digit code</label>
              <input id="factor-code" className="ky-code-input" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} autoFocus required />
            </div>
            <button type="submit" className="ky-auth-submit" disabled={busy}>Confirm</button>
            <button type="button" className="secondary-btn" disabled={busy} onClick={back}>Back</button>
          </form>
        )}

        {view.at === 'codes' && <>
          <p className="ky-auth-note">Each code signs you in once if you lose your code app. They are shown only now.</p>
          <div className="recovery-codes-grid">{view.codes.map((c) => <div key={c} className="recovery-code-item"><code>{c}</code></div>)}</div>
          <button type="button" className="secondary-btn" onClick={() => void copyPairingValue(view.codes.join('\n')).then(setCopied)}>{copied ? 'Copied' : 'Copy all'}</button>
          {user.recoveryReadiness ? (
            <form className="ky-auth-step" onSubmit={(e) => { e.preventDefault(); void confirmCodes(); }}>
              <p className="ky-auth-note">Keep them somewhere you can reach without this phone.</p>
              <div className="ky-auth-field">
                <label htmlFor="saved-code">Type one of the codes from where you saved them. It stays unused.</label>
                <input id="saved-code" autoComplete="off" autoCapitalize="none" spellCheck={false} value={code} onChange={(e) => setCode(e.target.value)} required />
              </div>
              <button type="submit" className="ky-auth-submit" disabled={busy}>Confirm and continue</button>
              <button type="button" className="ky-auth-link" disabled={busy} onClick={() => void run(finish, 'Could not continue.')}>I’ll confirm later</button>
            </form>
          ) : <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void run(finish, 'Could not continue.')}>I’ve saved them, continue</button>}
        </>}

        {view.at === 'ready' && <>
          <p className="ky-auth-note" role="status">Use your second factor once to sign in. Your apps open next.</p>
          <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void run(finish, 'Could not continue.')}>Continue</button>
        </>}
      </div>
      {stepUpPrompt}
    </AuthFrame>
  );
};
