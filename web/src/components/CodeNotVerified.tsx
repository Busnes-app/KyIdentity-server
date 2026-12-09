import { suite } from '../brand';

/** Shown on every page that handles keys: until KyVerify, the page's code is not attested. */
export function CodeNotVerified() {
  return <p className="alert-box" role="note">Code not verified: you&apos;re trusting {suite}&apos;s server for this page.</p>;
}
