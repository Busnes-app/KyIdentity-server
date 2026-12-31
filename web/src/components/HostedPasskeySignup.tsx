import { suite } from '../brand';
import { useEffect, useState } from 'react';
import { apiJson, errorMessage } from '../api';
import { hostedPasskeyLogin } from '../hostedPasskey';
import { parseBeginRegistration, parseSuccess } from '../parsers';
import { createPasskey, isPasskeySupported } from '../webauthn';
import { AuthFrame } from './AuthFrame';
import { SetupAgreement, useSetupAgreement } from './SetupAgreement';
import { usePoW } from '../pow';
import { PoWCheck, heldButton } from './PoWCheck';

export function HostedPasskeySignup() {
  const [grant, setGrant] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('grant') ?? '');
  const [address, setAddress] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const supported = isPasskeySupported();
  // The finish activates the account, so it carries a proof, solved while the page is open.
  const pow = usePoW('hosted_signup', Boolean(grant) && supported && !address);
  const agreement = useSetupAgreement(supported ? 'hosted_passkey' : null, grant);

  useEffect(() => {
    if (window.location.hash) window.history.replaceState(null, '', window.location.pathname);
  }, []);

  async function enroll() {
    if (pow.blocked || agreement.blocked) return;
    setBusy(true);
    setError('');
    try {
      const options = await apiJson('/api/auth/hosted-passkey/enroll/begin', parseBeginRegistration, {
        method: 'POST', body: JSON.stringify({ grant, ...agreement.body }),
      });
      const registration = await createPasskey(options);
      await apiJson('/api/auth/hosted-passkey/enroll/finish', parseSuccess, {
        method: 'POST', body: JSON.stringify({ grant, ...registration, ...agreement.body }),
        proof: pow.take,
      });
      setGrant('');
      setAddress(options.username);
    } catch (err) {
      agreement.refused(err);
      setError(errorMessage(err, `Could not create your passkey. Return to ${suite} signup if your setup link has expired.`));
    } finally {
      setBusy(false);
    }
  }

  async function signIn() {
    setBusy(true);
    setError('');
    try {
      const result = await hostedPasskeyLogin({ address });
      if (!result.success) throw new Error('Could not sign in with this passkey');
      window.location.replace('/');
    } catch (err) {
      setError(errorMessage(err, 'Could not sign in with this passkey'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthFrame>
      <div className="ky-auth-step">
        <h2>{address ? 'Your passkey is ready' : `Create your ${suite} passkey`}</h2>
        {error && <p role="alert">{error}</p>}
        {address ? (
          <>
            <p className="ky-auth-note">{address}</p>
            <button className="ky-auth-submit" type="button" onClick={signIn} disabled={busy}>
              {busy ? 'Signing in…' : 'Sign in with your passkey'}
            </button>
          </>
        ) : grant && supported ? (
          <>
            <p className="ky-auth-note">Use your device’s screen lock or security key to set up sign-in for your new address.</p>
            <SetupAgreement agreement={agreement} />
            <PoWCheck state={pow.state} onRetry={pow.retry} action="create your passkey" />
            <button className="ky-auth-submit" type="button" onClick={enroll} disabled={busy || agreement.blocked} {...heldButton(pow.blocked)}>
              {busy ? 'Creating passkey…' : 'Create passkey'}
            </button>
          </>
        ) : (
          <p role="status">{grant ? `Open ${suite} signup in a browser that supports passkeys.` : `Return to ${suite} signup to open your passkey setup link.`}</p>
        )}
      </div>
    </AuthFrame>
  );
}
