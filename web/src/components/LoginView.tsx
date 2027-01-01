import React, { useState, useEffect } from 'react';
import { ApiError, apiJson, isRecord, errorMessage } from '../api';
import { parseAuthStep, parseBeginLogin, parsePushStatus, parseSuccess } from '../parsers';
import { sameOriginPath } from '../returnTo';
import { getPasskeyAssertion, isPasskeySupported } from '../webauthn';
import type { User } from '../types';
import { ScanFace, RefreshCw, AlertCircle, LogIn } from 'lucide-react';
import { AuthFrame } from './AuthFrame';
import { hostedPasskeyLogin } from '../hostedPasskey';
import { usePoW } from '../pow';
import { opaqueLogin, parseKSF, parseLegacySalt } from '../opaque';
import { parseRegistration } from './AccountLinkView';
import { HOLD_MS } from '../firstSignIn';
import type { Credentials } from './SecondFactorSetup';

// 64 zero bytes: a KE3 that never verifies, sent when the envelope did not open.
const WRONG_PASSWORD_KE3 = 'A'.repeat(86);

function parseLoginStart(value: unknown) {
  if (!isRecord(value) || typeof value.handle !== 'string' || typeof value.ke2 !== 'string') throw new Error('The server sent an unreadable answer.');
  return { handle: value.handle, ke2: value.ke2, ksf: parseKSF(value.ksf), legacy: value.legacy === undefined ? undefined : parseLegacySalt(value.legacy) };
}

// authorization/cancel: the server names the application's callback, or nothing when the sign-in
// request was no longer live. It is never taken from this page's own address.
function parseCancelled(value: unknown) {
  if (!isRecord(value) || value.success !== true) throw new Error('The server sent an unreadable answer.');
  return { returnTo: typeof value.returnTo === 'string' ? value.returnTo : null, native: value.nativeCallback === true };
}

// legacy/finish: a registration for the new record and the sealed ticket for the next step.
function parseLegacyFinish(value: unknown) {
  if (!isRecord(value) || typeof value.upgrade !== 'string') throw new Error('The server sent an unreadable answer.');
  return { ...parseRegistration(value), upgrade: value.upgrade };
}

// legacy/upgrade: either the usual second-factor step, or a code sent to the verified address.
function parseLegacyStep(value: unknown) {
  if (isRecord(value) && value.codeRequired === true && typeof value.upgrade === 'string') return { codeRequired: true as const, upgrade: value.upgrade };
  return { codeRequired: false as const, step: parseAuthStep(value) };
}
import { exportNotice as exportText } from './EraseAccount';
import { PoWCheck, heldButton } from './PoWCheck';
import { names, profile, suite } from '../brand';
import { ForgotPassword } from './ForgotPassword';
import { signupURL } from '../guidedAPI';

interface LoginViewProps {
  /** credentials: what was typed, when a password was, for an account that must go on to set up a second factor. */
  onLoginSuccess: (user: User, credentials?: Credentials) => void;
  /** Signs in with these at once; if that fails, the ordinary form shows why. Without a password it only fills in the name. */
  initial?: Credentials;
}

/**
 * No new push is sent while one is still waiting or past the hourly allowance. Say so,
 * rather than leave a phone-only user facing a code form with no reason given.
 */
export function unsentPushNotice(resp: { mfaMethods: string[]; challengeId?: string }): string | null {
  return resp.mfaMethods.includes('push') && !resp.challengeId
    ? 'No new request could be sent to your phone just now: an earlier one may still be waiting, or too many were sent this hour. Wait a few minutes, then sign in again.'
    : null;
}

/**
 * Why finishing failed after the phone approved. `again` when the approval itself no longer
 * counts (the phone was removed since, or an older server took it): only a new sign-in sends
 * the phone a new request, so waiting on this page would never end.
 */
export function pushFinishProblem(err: unknown): { again: boolean; message: string } {
  return err instanceof ApiError && err.code === 'mfa_not_approved'
    ? { again: true, message: 'This approval no longer counts. Sign in again to get a new request on your phone.' }
    : { again: false, message: errorMessage(err, 'Could not finish signing in. Please sign in again.') };
}

export const LoginView: React.FC<LoginViewProps> = ({ onLoginSuccess, initial }) => {
  const interaction = new URLSearchParams(window.location.search).get('interaction');
  const [interactionDetails, setInteractionDetails] = useState<{ appName: string; username: string; requiresMFA: boolean; requiresPasskey: boolean; phoneApp: boolean } | null>(null);
  const [username, setUsername] = useState(initial?.username ?? '');
  useEffect(() => {
    if (!interaction) return;
    let active = true;
    apiJson('/api/auth/authorization/' + encodeURIComponent(interaction), value => {
      if (!isRecord(value) || typeof value.appName !== 'string' || typeof value.username !== 'string' || typeof value.requiresMFA !== 'boolean' || typeof value.requiresPasskey !== 'boolean') throw new Error('Invalid sign-in request');
      return { appName: value.appName, username: value.username, requiresMFA: value.requiresMFA, requiresPasskey: value.requiresPasskey, phoneApp: value.phoneApp !== false };
    }).then(details => { if (active) { setInteractionDetails(details); setUsername(details.username); } })
      .catch(err => { if (active) setError(errorMessage(err, 'Could not load sign-in request')); });
    return () => { active = false; };
  }, [interaction]);
  // Where a new customer signs up, if this server names a page. Nothing waits for it.
  const [signup, setSignup] = useState<string>();
  useEffect(() => {
    let active = true;
    void signupURL().then(url => { if (active) setSignup(url); });
    return () => { active = false; };
  }, []);
  // The page behind it leads to a paid plan, which a phone app must not link to. A request that
  // could not be read may be a phone app's; one that names its account has no use for the link.
  const offerSignup = interaction
    ? interactionDetails?.phoneApp === false && !interactionDetails.username
    : new URLSearchParams(window.location.search).get('from') !== 'app';
  const [password, setPassword] = useState(initial?.password ?? '');
  const [loading, setLoading] = useState(false);
  const [starting, setStarting] = useState(Boolean(initial?.password));
  const [authorizationRestarted, setAuthorizationRestarted] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // An export-only sign-in is told why before it goes on to the app.
  const [exportNotice, setExportNotice] = useState<{ text: string; user: User } | null>(null);
  // The phone app's callback, once the person cancelled a sign-in it started.
  const [cancelledTo, setCancelledTo] = useState<string | null>(null);
  const [hosted, setHosted] = useState(false);
  // Some account on this server signs in with a passkey alone.
  const [hostedPasskey, setHostedPasskey] = useState(false);
  useEffect(() => {
    let active = true;
    void apiJson('/api/auth/hosted-passkey/enabled', value => isRecord(value) && value.inUse === true)
      .then(inUse => { if (active) { setHosted(true); setHostedPasskey(inUse); } })
      // A server for one organisation has no such route. Any other failure says nothing, so the
      // button shows: an account without a password has no other way in.
      .catch(err => {
        if (!active || (err instanceof ApiError && err.status === 404)) return;
        setHostedPasskey(true);
        if (profile !== 'ky') setHosted(true);
      });
    return () => { active = false; };
  }, []);

  // MFA State
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaToken, setMfaToken] = useState('');
  const [mfaMode, setMfaMode] = useState<'push' | 'totp' | 'recovery' | 'webauthn' | 'legacy'>('push');
  // The self-hosted upgrade's mailed code: the sealed ticket and the code typed.
  const [legacyTicket, setLegacyTicket] = useState('');
  const [legacyCode, setLegacyCode] = useState('');
  const [mfaMethods, setMfaMethods] = useState<string[]>([]);
  const [totpCode, setTotpCode] = useState('');
  const [recoveryCode, setRecoveryCode] = useState('');
  const [challengeId, setChallengeId] = useState('');
  const [matchDigits, setMatchDigits] = useState('');
  const [forgot, setForgot] = useState(false);
  const [forgotSent, setForgotSent] = useState(false);

  // return_to is only ever a same-origin path (the server sends the /oauth/authorize URL
  // it was asked for). Following anything else would bounce the user off the trusted
  // sign-in origin the moment they authenticate, which is a phisher's ideal ending.
  const returnTo = sameOriginPath(new URLSearchParams(window.location.search).get('return_to'));

  // Proof of work for each form, solved while the user types (pow.ts).
  const loginPoW = usePoW('login', !mfaRequired && !forgot && !authorizationRestarted, username);
  const forgotPoW = usePoW('forgot', forgot && !forgotSent && !hosted, username);
  const recoveryPoW = usePoW('recovery', mfaRequired && mfaMode === 'recovery');

  // The answer is the same whether or not the account exists or mail is configured.
  const handleForgotSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || forgotPoW.blocked) return;
    setLoading(true);
    setError(null);
    try {
      await apiJson('/api/auth/password/forgot', parseSuccess, {
        method: 'POST', body: JSON.stringify({ identifier: username }),
        proof: forgotPoW.take,
      });
      setForgotSent(true);
    } catch (err) {
      setError(errorMessage(err, 'Could not request a reset'));
    } finally {
      setLoading(false);
    }
  };

  const handlePasswordSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || !password || loginPoW.blocked) return;
    await signIn();
  };

  const signIn = async () => {
    setLoading(true);
    setError(null);

    try {
      // OPAQUE: the password never leaves this browser.
      let handle = '';
      let ticket = '';
      const proof = await opaqueLogin(password, async (ke1) => {
        const start = await apiJson('/api/auth/opaque/login/start', parseLoginStart, {
          method: 'POST', body: JSON.stringify({ username, ke1 }), proof: loginPoW.take,
        });
        handle = start.handle;
        return start;
      }, async (h, registrationRequest) => {
        // The self-hosted upgrade: the old hash H, recomputed here, never upgrades alone.
        const answer = await apiJson('/api/auth/opaque/legacy/finish', parseLegacyFinish, {
          method: 'POST', body: JSON.stringify({ handle, h, registrationRequest }),
        });
        ticket = answer.upgrade;
        return answer;
      });
      if (proof !== null && typeof proof === 'object') {
        const next = await apiJson('/api/auth/opaque/legacy/upgrade', parseLegacyStep, {
          method: 'POST', body: JSON.stringify({ upgrade: ticket, ...proof, interaction: interaction ?? '' }),
        });
        if (next.codeRequired) {
          setLegacyTicket(next.upgrade);
          setMfaRequired(true);
          setMfaMode('legacy');
          return;
        }
        handleAuthStep(next.step);
        return;
      }
      // A wrong password still finishes, so the server answers and records it as usual.
      handleAuthStep(await apiJson('/api/auth/opaque/login/finish', parseAuthStep, {
        method: 'POST',
        body: JSON.stringify({ handle, ke3: proof ?? WRONG_PASSWORD_KE3, interaction: interaction ?? '' }),
      }));
    } catch (err) {
      setError(errorMessage(err, 'Authentication failed'));
    } finally {
      setLoading(false);
      setStarting(false);
    }
  };

  // The proof of work is waited for, however long a busy server makes it.
  useEffect(() => {
    if (!initial?.password) return;
    const timer = setTimeout(() => void signIn(), 0);
    // Left standing at the second factor, the page forgets it; one typed since then stays.
    const drop = setTimeout(() => setPassword(now => now === initial.password ? '' : now), HOLD_MS);
    return () => { clearTimeout(timer); clearTimeout(drop); };
  }, []);

  const handleLegacyCodeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      handleAuthStep(await apiJson('/api/auth/opaque/legacy/verify', parseAuthStep, {
        method: 'POST', body: JSON.stringify({ upgrade: legacyTicket, code: legacyCode.trim(), interaction: interaction ?? '' }),
      }));
    } catch (err) {
      setError(errorMessage(err, 'That code did not work'));
    } finally {
      setLoading(false);
    }
  };

  const handleAuthStep = (resp: ReturnType<typeof parseAuthStep>) => {
    if (resp.guidedSetup) {
      // A pending account resumes its unfinished setup; it gets no session.
      window.location.assign('/onboarding');
    } else if (resp.mfaRequired) {
      setMfaRequired(true);
      setMfaToken(resp.mfaToken ?? '');
      setMfaMethods(resp.mfaMethods);
      if (resp.challengeId && resp.matchDigits) {
        setChallengeId(resp.challengeId);
        setMatchDigits(resp.matchDigits);
      }
      if (resp.mfaMethods.includes('webauthn') && (isPasskeySupported() || resp.mfaMethods.length === 1)) {
        setMfaMode('webauthn');
      } else if (resp.challengeId && resp.matchDigits) {
        setMfaMode('push');
      } else {
        setMfaMode('totp');
      }
      const notice = unsentPushNotice(resp);
      if (notice) setError(notice);
    } else if (resp.success) {
      finishLogin(resp.user, resp.restartAuthorization);
    }
  };

  const finishLogin = (user: User | undefined, restartAuthorization = false) => {
    if (!user) {
      setError('The server reported a successful sign-in but returned no account');
      return;
    }
    if (user.enrollment?.restricted) {
      // Only setting up a second factor is open to this session; the app shows that at once.
      window.history.replaceState(null, '', '/');
      onLoginSuccess(user, password ? { username: user.username, password } : undefined);
      return;
    }
    if (user.passwordChangeRequired) { window.location.href = '/'; return; }
    if (restartAuthorization) {
      setMfaRequired(false);
      setAuthorizationRestarted(true);
      return;
    }
    if (user.enrollment?.exportOnly && toApp) setExportNotice({ text: exportText(user.enrollment), user });
    else goOn(user);
  };

  const toApp = Boolean(interaction || returnTo);
  const goOn = (user: User) => {
    if (interaction) {
      window.location.href = '/oauth/authorize?interaction=' + encodeURIComponent(interaction);
    } else if (returnTo) {
      window.location.href = returnTo;
    } else {
      onLoginSuccess(user, password ? { username: user.username, password } : undefined);
    }
  };

  // Push Challenge Poller
  useEffect(() => {
    if (!mfaRequired || mfaMode !== 'push' || !challengeId || !mfaToken) return;

    let isMounted = true;
    let finishing = false;
    const timeout = setTimeout(() => {
      if (!isMounted) return;
      setError('Push challenge expired. Please try again or use TOTP.');
      setMfaMode('totp');
    }, 5 * 60 * 1000);
    const interval = setInterval(async () => {
      try {
        const status = await apiJson('/api/auth/mfa/push/poll', parsePushStatus, {
          method: 'POST',
          body: JSON.stringify({ mfaToken, challengeId }),
        });

        if (!isMounted) return;

        if (status === 'approved') {
          clearInterval(interval);
          clearTimeout(timeout);
          finishing = true;
          // Complete login
          const finish = await apiJson('/api/auth/mfa/push/finish', parseAuthStep, {
            method: 'POST',
            body: JSON.stringify({ mfaToken, challengeId }),
          });
          if (finish.success) {
            finishLogin(finish.user, finish.restartAuthorization);
          }
        } else if (status === 'denied' || status === 'expired') {
          clearInterval(interval);
          clearTimeout(timeout);
          setError(`Push challenge ${status}. Please try again or use TOTP.`);
          setMfaMode('totp');
        }
      } catch (err) {
        if (!isMounted) return;
        const expired =
          (err instanceof ApiError && err.code === 'invalid_mfa_token') ||
          errorMessage(err, '').toLowerCase().includes('expired');
        if (expired) {
          clearInterval(interval);
          clearTimeout(timeout);
          setError('Push challenge expired. Please sign in again or use another MFA method.');
          setMfaMode('totp');
        } else if (finishing) {
          // Approved, but finishing failed: polling has stopped, so say so.
          const problem = pushFinishProblem(err);
          setError(problem.message);
          if (problem.again) {
            setChallengeId('');
            setMatchDigits('');
            setMfaToken('');
            setMfaRequired(false);
          }
        }
      }
    }, 2000);

    return () => {
      isMounted = false;
      clearInterval(interval);
      clearTimeout(timeout);
    };
  }, [mfaRequired, mfaMode, challengeId, mfaToken]);

  const handleTOTPSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpCode || totpCode.length < 6) return;

    setLoading(true);
    setError(null);

    try {
      const resp = await apiJson('/api/auth/mfa/totp/verify', parseAuthStep, {
        method: 'POST',
        body: JSON.stringify({ mfaToken, code: totpCode }),
      });
      if (resp.success) {
        finishLogin(resp.user, resp.restartAuthorization);
      }
    } catch (err) {
      setError(errorMessage(err, 'Invalid TOTP code'));
    } finally {
      setLoading(false);
    }
  };

  const signInWithHostedPasskey = async () => {
    if (!username.trim()) {
      setError(`Enter your ${suite} address to continue with a passkey.`);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const resp = await hostedPasskeyLogin({ address: username, interaction: interaction ?? '' });
      if (resp.success) finishLogin(resp.user, resp.restartAuthorization);
    } catch (err) {
      setError(errorMessage(err, 'Could not sign in with this passkey'));
    } finally {
      setLoading(false);
    }
  };

  const submitPasskey = async () => {
    setError(null);
    setLoading(true);

    try {
      const begun = await apiJson('/api/auth/mfa/webauthn/begin', parseBeginLogin, {
        method: 'POST',
        body: JSON.stringify({ mfaToken }),
      });
      const assertion = await getPasskeyAssertion(begun);
      const resp = await apiJson('/api/auth/mfa/webauthn/verify', parseAuthStep, {
        method: 'POST',
        body: JSON.stringify({ mfaToken, ...assertion }),
      });
      if (resp.success) {
        finishLogin(resp.user, resp.restartAuthorization);
      }
    } catch (err) {
      setError(errorMessage(err, 'Passkey sign-in failed'));
    } finally {
      setLoading(false);
    }
  };

  const handleRecoverySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!recoveryCode || recoveryPoW.blocked) return;

    setLoading(true);
    setError(null);

    try {
      const resp = await apiJson('/api/auth/mfa/recovery/verify', parseAuthStep, {
        method: 'POST',
        body: JSON.stringify({ mfaToken, code: recoveryCode }),
        proof: recoveryPoW.take,
      });
      if (resp.success) {
        finishLogin(resp.user, resp.restartAuthorization);
      }
    } catch (err) {
      setError(errorMessage(err, 'Invalid recovery code'));
    } finally {
      setLoading(false);
    }
  };

  const cancelInteraction = async () => {
    setLoading(true);
    try {
      const { returnTo: target, native } = await apiJson('/api/auth/authorization/cancel', parseCancelled, { method: 'POST', body: JSON.stringify({ interaction }) });
      if (!target) {
        // Still in the browser page a phone app opened, as far as this page knows.
        window.location.href = interactionDetails?.phoneApp === false ? '/' : '/?from=app';
        return;
      }
      // Only a tap opens an app link for certain. Going there by itself could load it as a web
      // page instead, and this page with the button would be gone.
      if (native) setCancelledTo(target);
      else window.location.replace(target);
    } catch (err) {
      setError(errorMessage(err, 'Could not cancel sign-in'));
      setLoading(false);
    }
  };

  const canUseWebauthn = mfaMethods.includes('webauthn') && isPasskeySupported();
  const spinner = <RefreshCw className="spin" size={16} aria-hidden="true" />;

  if (starting) return (
    <AuthFrame>
      <div className="ky-auth-step" aria-busy="true">
        <h2>Signing you in</h2>
        <p role="status" className="ky-auth-note">Account: <strong>{username}</strong>. This takes a moment.</p>
        <PoWCheck state={loginPoW.state} onRetry={loginPoW.retry} action="sign in" />
      </div>
    </AuthFrame>
  );

  if (authorizationRestarted) return (
    <AuthFrame>
      <h2>You’re signed in</h2>
      <p role="status" className="ky-auth-note">The application’s sign-in request expired or was cancelled. Return to the application and start sign-in again.</p>
      <a className="ky-auth-submit" href="/">Go to your dashboard</a>
    </AuthFrame>
  );

  if (exportNotice) return (
    <AuthFrame>
      <h2>You can export your data</h2>
      <p role="status" className="ky-auth-note">{exportNotice.text}</p>
      <button type="button" className="ky-auth-submit" onClick={() => goOn(exportNotice.user)}>Continue</button>
    </AuthFrame>
  );
  if (cancelledTo) return (
    <AuthFrame>
      <h2>Sign-in cancelled</h2>
      <p role="status" className="ky-auth-note">Use the button below to go back.</p>
      <a className="ky-auth-submit" href={cancelledTo}>Return to {interactionDetails?.appName ?? 'the app'}</a>
    </AuthFrame>
  );
  // The recovery routes exist exactly where the hosted passkey routes do.
  if (forgot && hosted) return <ForgotPassword address={username} onBack={() => { setForgot(false); setError(null); }} />;

  return (
    <AuthFrame>
      {error && (
        <div className="alert-box error" role="alert">
          <AlertCircle size={16} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {!mfaRequired && forgot && (
        <form onSubmit={handleForgotSubmit} aria-busy={loading || forgotPoW.blocked}>
          <h2>Reset your password</h2>
          {forgotSent ? (
            <p className="ky-auth-note">If that account exists and mail delivery is set up, a reset link is on its way and stays valid for 30 minutes. Otherwise ask an administrator for a link.</p>
          ) : (
            <>
              <p className="ky-auth-note">Enter your username or email address.</p>
              <div className="ky-auth-field">
                <label htmlFor="forgot-identifier">Username or email</label>
                <input id="forgot-identifier" type="text" autoComplete="username" autoCapitalize="none" spellCheck={false} value={username} onChange={(e) => setUsername(e.target.value)} autoFocus required />
              </div>
              <PoWCheck state={forgotPoW.state} onRetry={forgotPoW.retry} action="send the link" />
              <button type="submit" className="ky-auth-submit" disabled={loading} {...heldButton(forgotPoW.blocked)}>{loading ? spinner : 'Send reset link'}</button>
            </>
          )}
          <button type="button" className="ky-auth-link" onClick={() => { setForgot(false); setForgotSent(false); setError(null); }}>Back to sign in</button>
        </form>
      )}

      {!mfaRequired && !forgot && (
        <form onSubmit={handlePasswordSubmit} aria-busy={loading || loginPoW.blocked}>
          {interaction && <h2>Verify your sign-in</h2>}
          {interactionDetails && <p className="ky-auth-note">Continue to {interactionDetails.appName}. {interactionDetails.requiresPasskey ? 'Use your password and an enrolled passkey. Other factors do not meet this request.' : interactionDetails.requiresMFA ? 'Use your password and an enrolled authenticator or passkey. Recovery codes do not meet this request.' : 'Enter your password and complete any enrolled second factor.'}</p>}
          <div className="ky-auth-field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              type="text"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              readOnly={Boolean(interactionDetails?.username)}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoFocus
              required
            />
          </div>
          <div className="ky-auth-field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          <PoWCheck state={loginPoW.state} onRetry={loginPoW.retry} action="sign in" />
          <button type="submit" className="ky-auth-submit" disabled={loading || Boolean(interaction && !interactionDetails)} {...heldButton(loginPoW.blocked)}>
            {loading ? spinner : <LogIn aria-hidden="true" />}
            <span>Sign in</span>
          </button>
          {hostedPasskey && isPasskeySupported() && (
            <button type="button" className="ky-auth-link" onClick={signInWithHostedPasskey}
              disabled={loading || Boolean(interaction && !interactionDetails)}>Sign in with a passkey</button>
          )}
          {(!interaction || hosted) && <button type="button" className="ky-auth-link" onClick={() => { setForgot(true); setError(null); }}>Forgot your password?</button>}
        </form>
      )}
      {!mfaRequired && !forgot && offerSignup && signup && (
        <p className="ky-auth-help">New to {suite}? <a className="ky-auth-link" href={signup} referrerPolicy="no-referrer">Create an account</a></p>
      )}

      {mfaRequired && mfaMode === 'webauthn' && (
        <div className="ky-auth-step">
          <h2>Use a passkey</h2>
          {!isPasskeySupported() && <p role="alert">This browser cannot use passkeys. Open the application in a browser with passkey support.</p>}
          <p className="ky-auth-note">Your browser will ask for a fingerprint, face, or security key.</p>
          <div className="match"><ScanFace size={56} aria-hidden="true" /></div>
          <button type="button" className="ky-auth-submit" onClick={submitPasskey} disabled={loading || !isPasskeySupported()}>
            {loading ? spinner : 'Continue with passkey'}
          </button>
          <div className="mfa-alt-links">
            {matchDigits && (
              <button type="button" className="ky-auth-link" onClick={() => setMfaMode('push')}>Approve on your phone instead</button>
            )}
            {!interactionDetails?.requiresPasskey && mfaMethods.includes('totp') && <button type="button" className="ky-auth-link" onClick={() => setMfaMode('totp')}>Enter a six-digit code</button>}
            {!interactionDetails?.requiresMFA && <button type="button" className="ky-auth-link" onClick={() => setMfaMode('recovery')}>Use a recovery code</button>}
          </div>
        </div>
      )}

      {mfaRequired && mfaMode === 'push' && (
        <div className="ky-auth-step">
          <h2>Check your phone</h2>
          <p className="ky-auth-note">Open {names.auth} on your phone and type in this number.</p>
          <div className="match" aria-live="polite">
            <b>{matchDigits}</b>
            <span>Type it into {names.auth} to approve this sign-in.</span>
          </div>
          <div className="wait"><i />Waiting for approval.</div>
          <div className="mfa-alt-links">
            {canUseWebauthn && (
              <button type="button" className="ky-auth-link" onClick={() => setMfaMode('webauthn')}>Use a passkey instead</button>
            )}
            {!interactionDetails?.requiresPasskey && mfaMethods.includes('totp') && <button type="button" className="ky-auth-link" onClick={() => setMfaMode('totp')}>Enter a six-digit code</button>}
            {!interactionDetails?.requiresMFA && <button type="button" className="ky-auth-link" onClick={() => setMfaMode('recovery')}>Use a recovery code</button>}
          </div>
        </div>
      )}

      {mfaRequired && mfaMode === 'totp' && (
        <form onSubmit={handleTOTPSubmit}>
          <h2>Enter your six-digit code</h2>
          <div className="ky-auth-field">
            <label htmlFor="totp-code">Six-digit code</label>
            <input
              id="totp-code"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              className="ky-code-input"
              placeholder="000000"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              autoFocus
              required
            />
          </div>
          <button type="submit" className="ky-auth-submit" disabled={loading || totpCode.length < 6}>
            {loading ? spinner : 'Continue'}
          </button>
          <div className="mfa-alt-links">
            {canUseWebauthn && (
              <button type="button" className="ky-auth-link" onClick={() => setMfaMode('webauthn')}>Use a passkey instead</button>
            )}
            {matchDigits && (
              <button type="button" className="ky-auth-link" onClick={() => setMfaMode('push')}>Approve on your phone instead</button>
            )}
            {!interactionDetails?.requiresMFA && <button type="button" className="ky-auth-link" onClick={() => setMfaMode('recovery')}>Use a recovery code</button>}
          </div>
        </form>
      )}

      {mfaRequired && mfaMode === 'legacy' && (
        <form onSubmit={handleLegacyCodeSubmit}>
          <h2>Check your email</h2>
          <p className="ky-auth-note">Your sign-in is being upgraded so your password never reaches the server. To confirm it’s you, enter the eight-digit code we just emailed you. It expires in 10 minutes.</p>
          <div className="ky-auth-field">
            <label htmlFor="legacy-code">Eight-digit code</label>
            <input id="legacy-code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={8} className="ky-code-input"
              placeholder="00000000" value={legacyCode} onChange={(e) => setLegacyCode(e.target.value)} autoFocus required />
          </div>
          <button type="submit" className="ky-auth-submit" disabled={loading || legacyCode.trim().length < 8}>{loading ? spinner : 'Continue'}</button>
        </form>
      )}

      {mfaRequired && mfaMode === 'recovery' && (
        <form onSubmit={handleRecoverySubmit} aria-busy={loading || recoveryPoW.blocked}>
          <h2>Use a recovery code</h2>
          <p className="ky-auth-note">Each code works once.</p>
          <div className="ky-auth-field">
            <label htmlFor="recovery-code">Recovery code</label>
            <input
              id="recovery-code"
              type="text"
              autoComplete="one-time-code"
              autoCapitalize="none"
              spellCheck={false}
              className="ky-code-input"
              placeholder="XXXX-XXXX"
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value)}
              autoFocus
              required
            />
          </div>
          <PoWCheck state={recoveryPoW.state} onRetry={recoveryPoW.retry} />
          <button type="submit" className="ky-auth-submit" disabled={loading || !recoveryCode} {...heldButton(recoveryPoW.blocked)}>
            {loading ? spinner : 'Continue'}
          </button>
          <div className="mfa-alt-links">
            {canUseWebauthn && (
              <button type="button" className="ky-auth-link" onClick={() => setMfaMode('webauthn')}>Use a passkey instead</button>
            )}
            {!interactionDetails?.requiresPasskey && mfaMethods.includes('totp') && <button type="button" className="ky-auth-link" onClick={() => setMfaMode('totp')}>Enter a six-digit code</button>}
          </div>
        </form>
      )}

      {interaction && <button type="button" className="ky-auth-link" disabled={loading} onClick={cancelInteraction}>Cancel sign-in</button>}
    </AuthFrame>
  );
};
