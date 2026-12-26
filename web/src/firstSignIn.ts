import { useEffect, useRef, useState } from 'react';
import { logout } from './api';
import type { Credentials } from './components/SecondFactorSetup';
import type { User } from './types';

/** How long a typed password may wait in memory: for the second factor, then for the sign-in. */
export const HOLD_MS = 10 * 60 * 1000;

/**
 * Carries one typed password from an activation or sign-in through setting up a second factor
 * to the sign-in with that factor, so it is typed once. The server gives nothing for it: the
 * restricted session ends, and the new one passes every check of an ordinary sign-in. Kept in
 * memory only, for ten minutes at most on each of the two pages, and dropped the moment the session ends any other way,
 * so a sign-out from elsewhere is never undone here.
 */
export function useFirstSignIn() {
  // For the step-up while the factor is set up.
  const [held, setHeld] = useState<Credentials | null>(null);
  // The same value for `restart`, whose caller may date from before the time ran out.
  const current = useRef<Credentials | null>(null);
  const hold = (credentials: Credentials | null) => {
    current.current = credentials;
    setHeld(credentials);
  };
  // For the sign-in page; an empty password only fills in the name.
  const [initial, setInitial] = useState<Credentials | undefined>(undefined);
  // After an activation the step is shown once, even where a deadline still allows waiting.
  const [offer, setOffer] = useState(false);

  useEffect(() => {
    if (!held) return;
    const timer = setTimeout(() => hold(null), HOLD_MS);
    return () => clearTimeout(timer);
  }, [held]);

  useEffect(() => {
    if (!initial?.password) return;
    const timer = setTimeout(() => setInitial({ username: initial.username, password: '' }), HOLD_MS);
    return () => clearTimeout(timer);
  }, [initial]);

  const forget = () => {
    hold(null);
    setInitial(undefined);
    setOffer(false);
  };

  return {
    held, initial, offer, forget,
    activated(credentials: Credentials) {
      setInitial(credentials);
      setOffer(true);
    },
    signedIn(user: User, credentials?: Credentials) {
      const e = user.enrollment;
      const waits = Boolean(offer && e?.required && !e.enrolled);
      setInitial(undefined);
      hold((e?.restricted || waits) && credentials ? credentials : null);
      setOffer(waits);
    },
    /** Ends the session and fills in the next sign-in. False when the server was not reached. */
    async restart(user: User): Promise<boolean> {
      if (!(await logout())) return false;
      // Nothing is held any more when the time ran out, or when the session had already ended
      // by a sign-out elsewhere or its expiry: ask again.
      const password = current.current?.password ?? '';
      hold(null);
      setOffer(false);
      setInitial({ username: user.username, password });
      return true;
    },
  };
}
