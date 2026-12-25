import React, { useEffect, useState } from 'react';
import type { PoWState } from '../pow';

/**
 * The proof-of-work check under a sign-in form. Invisible while the server is not busy; a
 * submit that waits more than a second says so. While busy, a visible check with progress,
 * and the form's submit button is held (aria-disabled, still focusable) until it is done.
 * One live region announces the start, each quarter, and the end.
 */
export const PoWCheck: React.FC<{ state: PoWState; onRetry: () => void; action?: string; id?: string }> = ({ state, onRetry, action = 'continue', id = 'ky-pow-check' }) => {
  const visible = state.busy && state.status === 'solving';
  const quarter = Math.min(3, Math.floor(state.progress * 4));
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (visible) setDone(false);
    else if (state.busy && state.status === 'ready') setDone(true);
  }, [visible, state.busy, state.status]);

  let announce = '';
  if (visible) announce = quarter === 0 ? 'Checking your connection.' : `Checking your connection: ${quarter * 25}% searched.`;
  else if (done && state.status === 'ready') announce = `Check complete. You can ${action} now.`;
  else if (state.slow) announce = 'Checking this browser…';

  return (
    <>
      {state.status === 'error' && (
        <div className="alert-box error ky-pow-error" role="alert">
          <span>{state.error ?? 'The security check failed.'}</span>
          <button type="button" className="ky-auth-link" onClick={onRetry}>Try the check again</button>
        </div>
      )}
      {visible && (
        <div className="ky-pow-check" id={id}>
          <p className="ky-auth-note">Checking your connection, this takes a few seconds while we’re busy.</p>
          <progress max={1} value={state.progress} aria-label="Connection check progress" />
        </div>
      )}
      <p className="ky-auth-check" role="status" aria-live="polite" aria-atomic="true">{announce}</p>
    </>
  );
};

/** Props for a button the check (of the same id) may hold: focusable, announced as unavailable. */
export function heldButton(blocked: boolean, id = 'ky-pow-check'): { 'aria-disabled'?: true; 'aria-describedby'?: string } {
  return blocked ? { 'aria-disabled': true, 'aria-describedby': id } : {};
}
