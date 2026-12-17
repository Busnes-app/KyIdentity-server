import { createContext, useContext, useEffect } from 'react';
import { suite } from '../brand';

/**
 * Shown on every page that handles keys: until KyVerify, the page's code is not attested. The
 * suite's shared box (`.ky-code-notice` in index.css), the same in every hosted Krotri app.
 */
export function CodeNotVerified() {
  return <p className="ky-code-notice" role="note">Code not verified: you&apos;re trusting {suite}&apos;s server for this page.</p>;
}

/** Set by the app shell: an in-app key page turns the notice on under the legal footer. */
export const CodeNoticeContext = createContext<(on: boolean) => void>(() => {});

/** Shows the notice under the app shell's legal footer while the calling page is mounted. */
export function useCodeNotice() {
  const show = useContext(CodeNoticeContext);
  useEffect(() => { show(true); return () => show(false); }, [show]);
}
