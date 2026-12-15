import { useEffect, useRef, useState } from 'react';
import { errorMessage } from '../api';
import { formatSAS, sealTransfer } from '../keyringCrypto';
import type { RingContext } from '../keyringCrypto';
import {
  ceremonyLock, ceremonyStatus, ceremonyScope, clearCeremonyWarning, finishCeremony, lockHeld, releaseCeremony,
  reserveCeremony,
} from '../keyringCeremony';
import { approveTransfer, endTransfer, listTransfers, ringPaths } from '../keyringAPI';
import type { ListedTransfer } from '../keyringAPI';
import { runApprover } from '../keyringTransfer';
import { isCancelled } from './StepUpPrompt';

export const APPROVE_ONLY = 'Approve only a browser you are holding and just asked to unlock.';
export const ENDED_WARNING = 'That request ended unexpectedly. If you didn’t cancel it, someone may be interfering. Start again from the new browser.';

type Review = { entry: ListedTransfer; sas: string | null };

/**
 * Settings on a trusted browser: requests from the account's other sessions, each with
 * only the context the server has (its sign-in time). Review runs one ceremony; Deny
 * ends a request without one.
 */
export function TransferApproval({ context, device, getRoot, requestGrant }: {
  context: RingContext;
  device: { id: string; capability: string };
  getRoot: () => Uint8Array<ArrayBuffer> | undefined;
  requestGrant: (reason: string, operation: string) => Promise<string>;
}) {
  const scope = ceremonyScope(device.id, context);
  const [pending, setPending] = useState<ListedTransfer[]>([]);
  const [status, setStatus] = useState({ warning: false, cooldownUntil: 0 });
  const [review, setReview] = useState<Review | null>(null);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const decision = useRef<((choice: 'approve' | 'deny') => void) | null>(null);
  const controller = useRef<AbortController | null>(null);
  const locks = globalThis.navigator?.locks;

  const refresh = async () => {
    setPending(await listTransfers(device.capability));
    setStatus(await ceremonyStatus(scope, id => locks ? lockHeld(locks, ceremonyLock(scope, id)) : Promise.resolve(false)));
  };
  const attempt = (work: () => Promise<void>) => {
    setError('');
    void work().catch(err => setError(errorMessage(err, 'The keyring could not complete this action.')));
  };

  useEffect(() => {
    attempt(refresh);
    return () => controller.current?.abort();
  }, [scope]);

  const start = (entry: ListedTransfer) => {
    if (!locks) {
      setError('This browser cannot coordinate approvals between tabs.');
      return;
    }
    const current = new AbortController();
    controller.current = current;
    setMessage('');
    setError('');
    setReview({ entry, sas: null });
    void locks.request(ceremonyLock(scope, entry.id), () => runApprover(context, entry, {
      capability: device.capability,
      signal: current.signal,
      ceremony: {
        reserve: (id, expiresAt) => reserveCeremony(scope, id, expiresAt),
        finish: (id, warn) => finishCeremony(scope, id, warn),
        release: id => releaseCeremony(scope, id),
      },
      // Leaving the page abandons the choice, which ends the ceremony and frees its lock.
      decide: sas => new Promise((resolve, reject) => {
        if (current.signal.aborted) return reject(current.signal.reason);
        current.signal.addEventListener('abort', () => reject(current.signal.reason), { once: true });
        decision.current = resolve;
        setReview({ entry, sas });
      }),
      seal: async approval => {
        const path = ringPaths.transfer(entry.id) + '/approve';
        const grant = await requestGrant(APPROVE_ONLY, 'PUT ' + path);
        const root = getRoot();
        if (!root) throw new Error('Unlock this browser, then start again from the new browser.');
        await approveTransfer(entry.id, await sealTransfer(approval, root), grant, device.capability);
      },
      retry: isCancelled,
    })).then(outcome => {
      setMessage(outcome === 'approved' ? 'Approved. The new browser is unlocking.'
        : outcome === 'denied' ? 'Denied.' : 'Another browser already answered that request, or it ended.');
    }).catch(err => {
      if (!current.signal.aborted) setError(errorMessage(err, ENDED_WARNING));
    }).finally(() => {
      decision.current = null;
      if (controller.current === current) controller.current = null;
      if (current.signal.aborted) return;
      setReview(null);
      attempt(refresh);
    });
  };

  const cooling = status.cooldownUntil > 0;
  const unlocked = getRoot() !== undefined;
  return <div className="settings-section">
    <h3>Browsers asking to unlock</h3>
    {status.warning && <div role="alert" className="alert-box error">
      <p>{ENDED_WARNING}</p>
      <button type="button" className="secondary-btn sm" onClick={() => attempt(async () => { await clearCeremonyWarning(scope); await refresh(); })}>Dismiss</button>
    </div>}
    {error && <p role="alert" className="alert-box error">{error}</p>}
    {message && <p role="status" className="alert-box">{message}</p>}
    {cooling && <p role="status">This browser has reviewed 3 requests in 10 minutes. You can review another after {new Date(status.cooldownUntil).toLocaleTimeString()}.</p>}
    <p className="text-muted text-sm">{APPROVE_ONLY}</p>
    {review ? (review.sas === null
      ? <p role="status">Waiting for the new browser…</p>
      : <div className="alert-box" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
        <p style={{ margin: 0 }}>Check that the new browser shows</p>
        <p className="font-mono" style={{ margin: 0, fontSize: '2rem', letterSpacing: '0.1em' }}>{formatSAS(review.sas)}</p>
        <div className="form-row keyring-actions">
          <button type="button" className="primary-btn" onClick={() => decision.current?.('approve')}>Approve</button>
          <button type="button" className="secondary-btn danger" onClick={() => decision.current?.('deny')}>Deny</button>
        </div>
      </div>)
      : pending.length === 0 ? <p>No browsers are waiting.</p>
        : <ul className="keyring-devices">{pending.map(p => (
          <li key={p.id}>
            <div><strong>Another session on your account</strong>
              <span className="text-muted text-sm"> Signed in {new Date(p.signed_in_at * 1000).toLocaleString()}</span></div>
            <div className="form-row keyring-actions">
              <button type="button" className="secondary-btn sm" disabled={!unlocked || cooling} onClick={() => start(p)}>Review</button>
              <button type="button" className="secondary-btn danger sm" onClick={() => attempt(async () => { await endTransfer(p.id, device.capability); await refresh(); })}>Deny</button>
            </div>
          </li>))}</ul>}
    {!review && !unlocked && pending.length > 0 && <p className="text-muted text-sm">Unlock this browser to review a request.</p>}
    {!review && <button type="button" className="secondary-btn sm" onClick={() => attempt(refresh)}>Refresh</button>}
  </div>;
}
