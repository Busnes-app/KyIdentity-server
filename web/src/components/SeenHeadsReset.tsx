import { useState } from 'react';
import { ApiError, apiRequest, errorMessage } from '../api';
import { names } from '../brand';
import type { User } from '../types';
import { AuthFrame } from './AuthFrame';
import { isCancelled, useStepUp } from './StepUpPrompt';

/**
 * /seen-heads-reset: the owner resets their encrypted-workspace record (docs/SEEN-HEADS.md,
 * "Reset"; kydrive-server docs/VAULT-INTEGRATION.md, "Recovering from the account cap").
 * KyDrive's vault page signs the record reset that keeps the account's own key, in the owner's
 * browser, and opens this page with it in the URL fragment, which no server receives. This page
 * trusts nothing in it: it submits it only after the owner, signed in here, confirms and passes
 * step-up, and with keep_key, so the server refuses any key but the one already pinned. A link
 * someone else made can therefore pin nothing of theirs.
 */
export const SEEN_RESET_PATH = '/seen-heads-reset';
export const SEEN_RESET_OPERATION = 'DELETE /api/user/keyring/seen-heads/record-key';
const STORE = 'kyidentity-seen-heads-reset';
export type SeenResetOp = { key: string; sig: string };

const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX = 16 << 10;

/** parseSeenReset reads `#key=<base64url>&sig=<base64url>`, or null for anything else. */
export function parseSeenReset(hash: string): SeenResetOp | null {
  const q = new URLSearchParams(hash.replace(/^#/, ''));
  const key = q.get('key') ?? '', sig = q.get('sig') ?? '';
  if ([...q.keys()].length !== 2 || !B64URL.test(key) || !B64URL.test(sig) || key.length > MAX || sig.length > MAX) return null;
  return { key, sig };
}

/**
 * captureSeenReset moves the signed reset out of the address bar before anything renders (the
 * app rewrites unknown hashes, and the owner may sign in first), keeping it for this tab only.
 */
export function captureSeenReset(loc: Pick<Location, 'pathname' | 'hash'> = window.location, store: Storage = sessionStorage, history: Pick<History, 'replaceState'> = window.history) {
  if (loc.pathname !== SEEN_RESET_PATH || !loc.hash) return;
  const op = parseSeenReset(loc.hash);
  try { if (op) store.setItem(STORE, JSON.stringify(op)); else store.removeItem(STORE); } catch { /* storage blocked: nothing to submit */ }
  history.replaceState(null, '', SEEN_RESET_PATH);
}

export function storedSeenReset(store: Storage = sessionStorage): SeenResetOp | null {
  try {
    const v: unknown = JSON.parse(store.getItem(STORE) ?? 'null');
    if (!v || typeof v !== 'object') return null;
    const { key, sig } = v as Record<string, unknown>;
    return typeof key === 'string' && typeof sig === 'string' ? parseSeenReset(`key=${key}&sig=${sig}`) : null;
  } catch { return null; }
}

export function forgetSeenReset(store: Storage = sessionStorage) {
  try { store.removeItem(STORE); } catch { /* nothing kept */ }
}

const standard = (b64url: string) => {
  const s = b64url.replace(/-/g, '+').replace(/_/g, '/');
  return s + '='.repeat((4 - s.length % 4) % 4);
};

/** seenResetBody is the reset request: standard base64, and always keep_key. */
export function seenResetBody(op: SeenResetOp): string {
  return JSON.stringify({ new_key: standard(op.key), signature: standard(op.sig), keep_key: true });
}

/** What a refused reset means to the owner. */
export function seenResetError(err: unknown): string {
  if (err instanceof ApiError && err.status === 400) return `This reset no longer matches your record: it was signed for another key, or the record changed since. Go back to ${names.drive} and start the reset again.`;
  return errorMessage(err, 'The record could not be reset. Nothing was changed.');
}

type Step = 'confirm' | 'done' | 'cancelled';

export function SeenHeadsReset({ user }: { user: User }) {
  const [op] = useState(() => storedSeenReset());
  const [step, setStep] = useState<Step>('confirm');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const { requestGrant, stepUpPrompt } = useStepUp();

  const reset = async () => {
    if (!op) return;
    setBusy(true); setError('');
    try {
      let grant: string;
      try { grant = await requestGrant('Confirm it is you before your encrypted workspace record is reset.', SEEN_RESET_OPERATION); } catch (err) {
        if (isCancelled(err)) return;
        throw err;
      }
      await apiRequest('/api/user/keyring/seen-heads/record-key', { method: 'DELETE', stepUpToken: grant, body: seenResetBody(op) });
      forgetSeenReset();
      setStep('done');
    } catch (err) {
      setError(seenResetError(err));
    } finally { setBusy(false); }
  };
  const cancel = () => { forgetSeenReset(); setStep('cancelled'); };

  return <AuthFrame>
    {stepUpPrompt}
    <h2>Reset your encrypted workspace record</h2>
    {error && <div className="alert-box error" role="alert"><p>{error}</p></div>}
    <SeenResetView user={user} op={op} step={step} busy={busy} onReset={() => void reset()} onCancel={cancel} />
  </AuthFrame>;
}

/** SeenResetView is the page's content for each step, kept apart so tests can render it. */
export function SeenResetView({ user, op, step, busy, onReset, onCancel }: {
  user: Pick<User, 'username'>; op: SeenResetOp | null; step: Step; busy: boolean; onReset: () => void; onCancel: () => void;
}) {
  if (step === 'done') return <div role="status">
    <p>Your record was reset. Go back to {names.drive} and sign in again. Then, on each device, choose <strong>Re-check this device</strong>.</p>
    <p>Each workspace asks once on each device, with "Nothing earlier to compare with", before it opens.</p>
  </div>;
  if (step === 'cancelled') return <div role="status"><p>Nothing was changed.</p><a className="secondary-btn" href="/">Go to your dashboard</a></div>;
  if (!op) return <div role="status">
    <p>There is no reset to confirm here. Start it from the encrypted workspace in {names.drive} that says the account has too many cancelled changes.</p>
    <a className="secondary-btn" href="/">Go to your dashboard</a>
  </div>;
  return <>
    <p>{names.drive} on one of your devices asked to reset the record your devices use to check each other's encrypted workspaces. You are signed in as <strong>{user.username}</strong>. Reset it only if you started this yourself, because a workspace said this account has too many cancelled changes.</p>
    <ul>
      <li>The record's history is cleared, so cancelled changes fit again. It keeps your encryption key.</li>
      <li>Every device must re-check, and each workspace then opens once on each device with "Nothing earlier to compare with".</li>
      <li>Changes only another device knew to refuse are no longer shared. Each device still refuses files older than it saw itself.</li>
      <li>You will sign in to {names.drive} again.</li>
    </ul>
    <div className="action-buttons-wrap">
      <button type="button" className="primary-btn danger" disabled={busy} onClick={onReset}>Reset record</button>
      <button type="button" className="secondary-btn" disabled={busy} onClick={onCancel}>Cancel</button>
    </div>
  </>;
}
