import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import QRCode from 'qrcode';
import { AlertCircle, Check, Copy } from 'lucide-react';
import { ApiError, errorMessage } from '../api';
import { checkGuidedSetup, guided, onMailRefused, onSetupOver, sealCheckedRecovery, setupOver, signupURL } from '../guidedAPI';
import type { ConfirmFactor, Setup } from '../guidedAPI';
import { formatRecoveryKey, newKeyringSecret } from '../keyringCrypto';
import { createKeyringDevice } from '../keyringDevice';
import { createPasskey, getPasskeyAssertion, isPasskeySupported } from '../webauthn';
import { AuthFrame, AuthHeadingContext } from './AuthFrame';
import { AccountLinkView } from './AccountLinkView';
import { downloadKit } from './Keyring';
import { names, profile, suite } from '../brand';

// Only the hosted (Krotri) build replaces the organisation's heading with the suite's.
const HEADING = profile === 'krotri' ? { wordmark: suite, tagline: `Set up your ${names.account}.`, } : null;

// A step answered invalid_setup: the setup credential lapsed, so show the expiry view.
const ExpiredContext = createContext<() => void>(() => {});

type View = 'checking' | 'expired' | 'unavailable' | 'done' | Setup | ConfirmFactor;

// The password step registers OPAQUE under the onboarding grant: the password never leaves
// the browser. Success sets the setup cookie; each later step reads its state from the server.
export function GuidedOnboarding({ grant }: { grant: string }) {
  const [registered, setRegistered] = useState(false);
  const [view, setView] = useState<View>('checking');

  useEffect(() => {
    if ((grant && !registered) || view !== 'checking') return;
    let live = true;
    void checkGuidedSetup().then((next) => { if (live) setView(next); });
    return () => { live = false; };
  }, [grant, registered, view]);

  const next = (completed: boolean) => setView(completed ? 'done' : 'checking');
  const expire = useCallback(() => setView('expired'), []);
  return (
    <AuthHeadingContext.Provider value={HEADING}>
      <ExpiredContext.Provider value={expire}>
      {grant && !registered
        ? <AccountLinkView kind="onboarding_grant" token={grant} onDone={() => setRegistered(true)} onInvalid={() => { setRegistered(true); expire(); }} />
        : <AuthFrame>
          {view === 'checking' && <p role="status">Checking your setup…</p>}
          {view === 'unavailable' && (
            <div className="ky-auth-step">
              <h2 role="alert">Could not check your setup</h2>
              <p className="ky-auth-note">Try again in this tab to continue where you left off.</p>
              <button type="button" className="secondary-btn" onClick={() => setView('checking')}>Try again</button>
            </div>
          )}
          {view === 'expired' && <Expired />}
          {view === 'done' && (
            <div className="ky-auth-step" role="status">
              <h2>You’re all set</h2>
              <p className="ky-auth-note">Your trial has started. Sign in with your new address and password.</p>
              <a className="ky-auth-submit" href="/">Sign in</a>
            </div>
          )}
          {typeof view === 'object' && (
            'confirm' in view ? <ConfirmStep factor={view.confirm} onDone={next} />
              : !view.recovery ? <RecoveryStep setup={view} onDone={next} />
              : !view.factor ? <FactorStep setup={view} onDone={next} />
                : <KitStep setup={view} product={names.account} onDone={next} />
          )}
        </AuthFrame>}
      </ExpiredContext.Provider>
    </AuthHeadingContext.Provider>
  );
}

function Expired() {
  const [over, setOver] = useState(setupOver);
  const [signup, setSignup] = useState<string>();
  useEffect(() => {
    if (over === false) return onSetupOver(() => setOver(true));
    let live = true;
    void signupURL().then((url) => { if (live) setSignup(url); });
    return () => { live = false; };
  }, [over]);
  return <ExpiredView over={over} signup={signup} />;
}

/** The setup can't go on in this tab: sign in to continue, or once its time is over, start again. */
export function ExpiredView({ over, signup }: { over: boolean | undefined; signup?: string }) {
  const again = signup && <a className={over ? 'ky-auth-submit' : 'ky-auth-link'} href={signup}>Sign up again</a>;
  if (over) {
    return (
      <div className="ky-auth-step">
        <h2>Please start again</h2>
        <p className="ky-auth-note">The time to finish this setup is over, so signing in won’t work. {signup ? 'Sign up again.' : 'Go back to the signup page and sign up again.'} If the address you chose is still taken, try it again later or choose another one.</p>
        {again}
      </div>
    );
  }
  return (
    <div className="ky-auth-step">
      <h2>Sign in to continue</h2>
      <p className="ky-auth-note">{over === false
        ? 'This page waited too long for the next step. Sign in with your new address and password to go on where you left off.'
        : `This setup page can’t be used any more. If your password is set already, sign in with your new address and that password to go on where you left off. If that doesn’t work, the time to finish is over: ${signup ? 'sign up again.' : 'go back to the signup page and sign up again.'}`}</p>
      <a className="ky-auth-submit" href="/">Sign in</a>
      {over === undefined && again}
    </div>
  );
}

export const isInvalidSetup = (err: unknown) => err instanceof ApiError && err.status === 401 && err.code === 'invalid_setup';

function useRun() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const expire = useContext(ExpiredContext);
  const run = async (fn: () => Promise<void>, fallback: string) => {
    setBusy(true);
    setError('');
    try {
      await fn();
    } catch (err) {
      if (isInvalidSetup(err)) return expire();
      setError(errorMessage(err, fallback));
    } finally {
      setBusy(false);
    }
  };
  const alert = error ? <div className="alert-box error" role="alert"><AlertCircle size={16} aria-hidden="true" /><span>{error}</span></div> : null;
  return { busy, run, alert };
}

const countryNames = new Intl.DisplayNames(['en'], { type: 'region' });
export const countryList = (codes: string[]) =>
  new Intl.ListFormat('en', { type: 'disjunction' }).format(codes.map((c) => countryNames.of(c) ?? c).sort((a, b) => a.localeCompare(b, 'en')));

const Progress = ({ n, label }: { n: number; label: string }) => <p className="ky-auth-note">Step {n} of 4 · {label}</p>;

function RecoveryStep({ setup, onDone }: { setup: Setup; onDone: (completed: boolean) => void }) {
  const { busy, run, alert } = useRun();
  const [kind, setKind] = useState<'email' | 'sms'>('email');
  const [contact, setContact] = useState('');
  const [sent, setSent] = useState(false);
  const [callable, setCallable] = useState(false);
  const [code, setCode] = useState('');
  const [refused, setRefused] = useState<'' | 'final' | 'sentAgain' | 'waiting' | 'unknown'>('');
  const [sends, setSends] = useState(0);
  useEffect(() => {
    setRefused('');
    if (sent && kind === 'email') return onMailRefused((again) => setRefused(again ? 'sentAgain' : 'final'), setRefused);
  }, [sent, kind, sends]);

  if (sent) {
    return (
      <form className="ky-auth-step" aria-busy={busy} onSubmit={(e) => { e.preventDefault(); void run(async () => onDone(await guided.verifyCode(code.trim())), 'Could not check the code.'); }}>
        <Progress n={2} label="Recovery contact" />
        <h2>Enter your code</h2>
        <p className="ky-auth-note">{refused === 'waiting' || refused === 'unknown' ? 'Your 6-digit code goes to' : 'We sent a 6-digit code to'} {contact}.</p>
        {refused === 'waiting' && <p className="ky-auth-note" role="status">The mail with your code isn’t sent yet. We keep trying, so you can wait here{setup.sms ? ' or use a mobile number' : ''}.</p>}
        {refused === 'unknown' && <><p className="ky-auth-note" role="status">We can’t tell whether the mail with your code was sent. If it isn’t there in a few minutes, ask for a new code.</p>
          <button type="button" className="secondary-btn" disabled={busy} onClick={() => { void run(async () => { await guided.sendCode('email', contact.trim()); setCode(''); setSends((n) => n + 1); }, 'Could not send a new code.'); }}>Send a new code</button></>}
        {kind === 'email' && !refused && <p className="ky-auth-note">Nothing after a few minutes? Look in the spam folder, or use a different contact.</p>}
        {refused === 'sentAgain' && <p className="ky-auth-note" role="status">The first mail didn’t arrive, so we sent the same code again another way. If it isn’t there in a few minutes, use a different address{setup.sms ? ' or a mobile number' : ''}.</p>}
        {refused === 'final' && <div className="alert-box error" role="alert"><AlertCircle size={16} aria-hidden="true" /><span>This address didn’t accept our mail. Use a different address{setup.sms ? ' or a mobile number' : ''}.</span></div>}
        {alert}
        <div className="ky-auth-field">
          <label htmlFor="guided-code">Code</label>
          <input id="guided-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} autoFocus required />
        </div>
        <button type="submit" className="ky-auth-submit" disabled={busy}>Verify</button>
        {callable && <><p className="ky-auth-note">No text? Wait at least a minute before requesting a call. Calls have a separate daily limit.</p><button type="button" className="secondary-btn" disabled={busy} onClick={() => { void run(async () => { await guided.sendCode('sms', contact.trim(), 'call'); setCode(''); }, 'Could not request a call. Wait a minute or use another recovery method.'); }}>Call this number instead</button></>}
        <button type="button" className="secondary-btn" disabled={busy} onClick={() => { setSent(false); setCode(''); }}>Use a different contact</button>
      </form>
    );
  }
  return (
    <form className="ky-auth-step" aria-busy={busy} onSubmit={(e) => { e.preventDefault(); void run(async () => { setCallable(await guided.sendCode(kind, contact.trim())); setSent(true); }, 'Could not send the code.'); }}>
      <Progress n={2} label="Recovery contact" />
      <h2>Add a recovery contact</h2>
      <p className="ky-auth-note">We’ll send reset instructions here if you ever lose access. Use an address outside {setup.address.split('@')[1]}.</p>
      {alert}
      {setup.sms && (
        <fieldset className="ky-auth-field">
          <legend>Send codes by</legend>
          <label><input type="radio" name="guided-kind" checked={kind === 'email'} onChange={() => setKind('email')} /> Email</label>
          <label><input type="radio" name="guided-kind" checked={kind === 'sms'} onChange={() => setKind('sms')} /> {setup.voice ? 'Text message' : 'Text message (US)'}</label>
        </fieldset>
      )}
      {kind === 'sms' && setup.voice && <p className="ky-auth-note">Use a mobile number from {countryList(setup.countries)}. From any other country, use a recovery email. Twilio Verify processes your number and verification traffic in its US1 region, including EU numbers. This is not EU-only processing. Security notices appear in your account and go to verified email contacts, not by text message.</p>}
      <div className="ky-auth-field">
        <label htmlFor="guided-contact">{kind === 'email' ? 'Recovery email' : setup.voice ? 'Mobile number with country code' : 'US mobile number'}</label>
        <input id="guided-contact" type={kind === 'email' ? 'email' : 'tel'} autoComplete={kind === 'email' ? 'email' : 'tel'} value={contact} onChange={(e) => setContact(e.target.value)} maxLength={254} autoFocus required />
      </div>
      <button type="submit" className="ky-auth-submit" disabled={busy}>Send code</button>
    </form>
  );
}

/** Copies a manual-pairing field, returning false when the clipboard is unavailable or refuses. */
export async function copyPairingValue(value: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}

function PairingField({ label, value, pin }: { label: string; value: string; pin?: boolean }) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'failed'>('idle');
  const live = useRef(true);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
      clearTimeout(timer.current);
    };
  }, []);
  const onCopy = async () => {
    const ok = await copyPairingValue(value);
    if (!live.current) return;
    setStatus(ok ? 'copied' : 'failed');
    clearTimeout(timer.current);
    timer.current = setTimeout(() => { if (live.current) setStatus('idle'); }, 2000);
  };
  return (
    <div className="ky-auth-pairing-row">
      <dt>{label}</dt>
      <dd>
        <code className={pin ? 'ky-auth-pairing-pin' : undefined}>{value}</code>
        <button type="button" className="ky-auth-copy" aria-label={`Copy ${label}`} onClick={() => void onCopy()}>
          {status === 'copied' ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
          <span>{status === 'copied' ? 'Copied' : status === 'failed' ? 'Select' : 'Copy'}</span>
        </button>
      </dd>
    </div>
  );
}

/** Step 3 pairing view: centred QR with quiet zone plus every field the app's manual dialog asks for. */
export function PairingView({
  pin,
  userId,
  serverUrl,
  hosted = HEADING !== null,
  drawQR,
  busy,
  onApprove,
  onBack,
}: {
  pin: string;
  userId: string;
  serverUrl: string;
  hosted?: boolean;
  drawQR: (el: HTMLCanvasElement | null) => void;
  busy: boolean;
  onApprove: () => void;
  onBack: () => void;
}) {
  return (
    <>
      <p className="ky-auth-note">
        {hosted
          ? `In ${names.auth}, scan this code or enter the PIN and User ID below.`
          : `In ${names.auth}, scan this code or enter the Server URL, PIN and User ID below.`}
      </p>
      <div className="ky-auth-qr">
        <canvas ref={drawQR} aria-label={`${names.auth} pairing code`} />
      </div>
      <dl className="ky-auth-pairing">
        {!hosted && <PairingField label="Server URL" value={serverUrl} />}
        <PairingField label="PIN" value={pin} pin />
        <PairingField label="User ID" value={userId} />
      </dl>
      <button type="button" className="ky-auth-submit" disabled={busy} onClick={onApprove}>I’ve paired {names.auth}</button>
      <button type="button" className="secondary-btn" disabled={busy} onClick={onBack}>Back</button>
    </>
  );
}

// The number to choose in the authenticator, at the shared .match display size.
export function MatchDigits({ digits }: { digits: string }) {
  return (
    <div className="match" role="status">
      <b>{digits}</b>
      <span>Approve the request in {names.auth} and choose this number.</span>
    </div>
  );
}

/** Sends an approval request to the paired phone and waits for its answer. */
function useApproval(run: ReturnType<typeof useRun>['run'], onDone: (completed: boolean) => void) {
  const [digits, setDigits] = useState('');
  // Until the phone answers, finish reads proof_rejected; it is asked again every 2 seconds.
  const approve = () => run(async () => {
    const challenge = await guided.kyauthChallenge();
    setDigits(challenge.digits);
    try {
      for (let i = 0; i < 45; i++) {
        try {
          onDone(await guided.kyauthFinish(challenge.id));
          return;
        } catch (err) {
          if (!(err instanceof ApiError && err.code === 'proof_rejected')) throw err;
        }
        await new Promise((r) => setTimeout(r, 2000));
      }
      throw new Error('No approval arrived. Try again.');
    } finally {
      setDigits('');
    }
  }, `Could not confirm ${names.auth}.`);
  return { digits, approve };
}

/** Signed in again during the set-up: setup goes on once the factor already set up is proved again. */
export function ConfirmStep({ factor, onDone }: { factor: ConfirmFactor['confirm']; onDone: (completed: boolean) => void }) {
  const { busy, run, alert } = useRun();
  const { digits, approve } = useApproval(run, onDone);
  const passkey = () => run(async () => {
    onDone(await guided.assertFinish(await getPasskeyAssertion(await guided.assertBegin(), undefined, 'required')));
  }, 'Could not use the passkey.');
  return (
    <div className="ky-auth-step" aria-busy={busy}>
      <h2>Continue your setup</h2>
      <p className="ky-auth-note">{factor === 'passkey' ? 'Use the passkey you already set up.' : `Approve the request in ${names.auth} on the phone you already paired.`} Then you go on where you left off.</p>
      {alert}
      {digits ? <MatchDigits digits={digits} />
        : factor === 'passkey' ? <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void passkey()}>Use your passkey</button>
          : <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void approve()}>Send a request</button>}
    </div>
  );
}

function FactorStep({ setup, onDone }: { setup: Setup; onDone: (completed: boolean) => void }) {
  const { busy, run, alert } = useRun();
  const [pairing, setPairing] = useState<{ qr: string; pin: string }>();
  const { digits, approve } = useApproval(run, onDone);
  const enrolled = useRef(false);
  // Drawn on every mount: the canvas comes back after a failed approval.
  const drawQR = useCallback((el: HTMLCanvasElement | null) => {
    if (el && pairing) void QRCode.toCanvas(el, pairing.qr, { width: 220, margin: 4 });
  }, [pairing]);

  // Registration, then a fresh user-verified assertion: only the second makes it the factor.
  const passkey = () => run(async () => {
    if (!enrolled.current) {
      const options = await guided.passkeyBegin();
      try {
        await guided.passkeyFinish(await createPasskey(options));
      } catch (err) {
        // This device already holds a passkey of this sign-up: use that one.
        if (!(err instanceof DOMException && err.name === 'InvalidStateError')) throw err;
      }
      enrolled.current = true;
    }
    onDone(await guided.assertFinish(await getPasskeyAssertion(await guided.assertBegin(), undefined, 'required')));
  }, 'Could not set up the passkey.');

  return (
    <div className="ky-auth-step" aria-busy={busy}>
      <Progress n={3} label="Second factor" />
      <h2>Add a second factor</h2>
      <p className="ky-auth-note">Your passkey or {names.auth} protects sign-ins. Resetting your password does not remove it.</p>
      {alert}
      {digits ? (
        <MatchDigits digits={digits} />
      ) : pairing ? (
        <PairingView
          pin={pairing.pin}
          userId={setup.ring.user_id}
          serverUrl={setup.ring.issuer}
          drawQR={drawQR}
          busy={busy}
          onApprove={() => void approve()}
          onBack={() => setPairing(undefined)}
        />
      ) : (
        <>
          {isPasskeySupported() && <button type="button" className="ky-auth-submit" disabled={busy} onClick={() => void passkey()}>Use a passkey</button>}
          <button type="button" className="secondary-btn" disabled={busy} onClick={() => void run(async () => setPairing(await guided.kyauthPair()), 'Could not start pairing.')}>Use {names.auth}</button>
        </>
      )}
    </div>
  );
}

function KitStep({ setup, product, onDone }: { setup: Setup; product: string; onDone: (completed: boolean) => void }) {
  const { busy, run, alert } = useRun();
  const [kit] = useState(() => {
    const secret = newKeyringSecret();
    const code = formatRecoveryKey(secret);
    secret.fill(0);
    return code;
  });
  const [typed, setTyped] = useState('');
  // Saving the kit calls nothing; asking the server keeps the setup credential alive.
  useEffect(() => {
    const keepAlive = setInterval(() => void checkGuidedSetup(), 4 * 60_000);
    return () => clearInterval(keepAlive);
  }, []);
  const text = [
    'Suite Emergency Kit', setup.ring.issuer, 'Account: ' + setup.address, '', kit, '',
    `Keep this somewhere safe. To regain access, sign in to ${product} and open Settings → Suite keyring.`,
    'Anyone with this kit and access to your account can unlock your suite keys.', '',
  ].join('\n');

  const save = () => run(async () => {
    const context = { ...setup.ring, keyring_version: crypto.randomUUID() };
    const root = newKeyringSecret();
    try {
      const recovery = await sealCheckedRecovery(context, kit, typed, root);
      const { wrapper: device } = await createKeyringDevice(context, root);
      onDone(await guided.keyring({ keyring_version: context.keyring_version, org_id: context.org_id, user_id: context.user_id, device, recovery }));
    } finally {
      root.fill(0);
    }
  }, 'Could not save your keyring.');

  return (
    <form className="ky-auth-step" aria-busy={busy} onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <Progress n={4} label="Emergency Kit" />
      <h2>Save your Emergency Kit</h2>
      <p className="ky-auth-note">It unlocks your encrypted data if you lose every trusted browser. We can’t recover it for you.</p>
      <div className="keyring-print"><pre className="keyring-code">{text}</pre></div>
      <div className="form-row keyring-actions">
        <button type="button" className="secondary-btn" onClick={() => downloadKit(text)}>Download kit</button>
        <button type="button" className="secondary-btn" onClick={() => window.print()}>Print kit</button>
      </div>
      {alert}
      <div className="ky-auth-field">
        <label htmlFor="guided-kit">Type the recovery key from your saved kit</label>
        <input id="guided-kit" autoComplete="off" spellCheck={false} maxLength={100} value={typed} onChange={(e) => setTyped(e.target.value)} required />
      </div>
      <button type="submit" className="ky-auth-submit" disabled={busy || !typed}>Confirm and finish</button>
    </form>
  );
}
