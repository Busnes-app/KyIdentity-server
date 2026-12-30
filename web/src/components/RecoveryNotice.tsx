import { ShieldAlert } from 'lucide-react';
import { names } from '../brand';
import type { User } from '../types';

/** What is missing before the person could get back in without this phone; null when nothing is, or the server does not say. */
export function recoveryAdvice(user: User): string | null {
  switch (user.recoveryReadiness) {
    case 'codes': return 'You need at least two unused recovery codes that you confirmed as saved. If you still have your codes, confirm them. Otherwise, or if they are not accepted, generate new ones. Keep them somewhere you can reach without this phone.';
    case 'passkeys': return 'You sign in with one passkey only. Add a second one that is not on this phone, such as a security key or another computer. Without it, losing this passkey locks you out.';
    case 'passkey_limit': return 'You have as many passkeys as an account can hold, so there is no room for a new one if you lose your phone. Remove one you no longer use.';
    case 'policy': return 'Your organisation does not allow a sign-in method that could replace a lost phone. Ask your administrator to allow passkeys or six-digit codes.';
    default: return null;
  }
}

/** Without a second factor the set-up prompt comes first, so this one waits. */
export function RecoveryNotice({ user, onOpen }: { user: User; onOpen?: () => void }) {
  const advice = user.mfaMethods?.length ? recoveryAdvice(user) : null;
  if (!advice) return null;
  return (
    <div className="alert-box warn" role="status">
      <ShieldAlert size={16} aria-hidden="true" />
      <span>{advice}{user.recoveryReadiness === 'codes' && ` Don’t keep your only copy of your ${names.vault} password in ${names.vault}.`}
        {onOpen && <>{' '}<button type="button" className="secondary-btn sm" onClick={onOpen}>Open account settings</button></>}</span>
    </div>
  );
}
