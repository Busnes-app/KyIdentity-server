import { useEffect, useRef, useState } from 'react';
import { ceremonyScope, dismissTransfers, noteForDialog } from '../keyringCeremony';
import { endTransfer, listTransfers, loadRing } from '../keyringAPI';
import type { ListedTransfer } from '../keyringAPI';
import { findKeyringDevice } from '../keyringDevice';
import { sleep } from '../keyringTransfer';
import { watchTransfers } from '../transferWatch';
import { Modal } from './Modal';
import { APPROVE_ONLY } from './TransferApproval';

type Watched = { scope: string; capability: string };

/** What the poller does with each list: badge every request, and maybe open the dialog. */
export async function promptSeen(scope: string, pending: ListedTransfer[], badge: (count: number) => void, show: (entries: ListedTransfer[]) => void) {
  badge(pending.length);
  const ids = await noteForDialog(scope, pending);
  if (ids.length) show(pending.filter(p => ids.includes(p.id)));
}

/**
 * The dialog. It never approves or sends a nonce, and never picks a request: Review
 * opens the list, where the user chooses. Neither action is the default. Deny ends
 * every request it shows, and says so when there is more than one.
 */
export function TransferDialog({ count, onReview, onDeny, onClose }: { count: number; onReview: () => void; onDeny: () => void; onClose: () => void }) {
  const title = count > 1 ? `${count} new browsers are asking to unlock your keyring.` : 'A new browser is asking to unlock your keyring.';
  return <Modal title={title} onClose={onClose}>
    <div className="modal-body">
      <p>{APPROVE_ONLY}</p>
      <div className="modal-footer" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '0.5rem' }}>
        <button type="button" className="secondary-btn" onClick={onReview}>Review</button>
        <button type="button" className="secondary-btn" onClick={onDeny}>{count > 1 ? `Not you? Deny all ${count}` : 'Not you? Deny'}</button>
      </div>
    </div>
  </Modal>;
}

/**
 * Starts the poller for this signed-in account, or returns null on a browser that holds
 * no device key for it: an untrusted browser never polls.
 */
export async function startPromptWatch(userID: string, locks: Pick<LockManager, 'request'>, onBadge: (count: number) => void,
  show: (entries: ListedTransfer[]) => void, still: () => boolean = () => true) {
  const ring = await loadRing();
  if (!still() || ring.user_id !== userID || !ring.keyring_version) return null;
  const device = await findKeyringDevice(ring, ring.wrappers.filter(w => w.kind === 'device').map(w => w.id));
  if (!still() || !device) return null;
  const scope = ceremonyScope(device.id, ring);
  const stop = watchTransfers({
    locks,
    lockName: 'kyidentity-transfer-watch:' + scope,
    list: () => listTransfers(device.capability),
    visible: () => document.visibilityState === 'visible',
    onVisibilityChange: listener => {
      document.addEventListener('visibilitychange', listener);
      return () => document.removeEventListener('visibilitychange', listener);
    },
    sleep,
    random: Math.random,
    seen: pending => promptSeen(scope, pending, onBadge, show),
  });
  return { stop, scope, capability: device.capability };
}

/** Watches for new-browser requests on a visible, signed-in page of a trusted browser. */
export function TransferPrompt({ userID, onReview, onBadge }: { userID: string; onReview: () => void; onBadge: (count: number) => void }) {
  const [shown, setShown] = useState<ListedTransfer[]>([]);
  const watched = useRef<Watched | null>(null);

  useEffect(() => {
    const locks = globalThis.navigator?.locks;
    if (!globalThis.isSecureContext || !globalThis.crypto?.subtle || typeof indexedDB === 'undefined' || !locks) return;
    let ended = false;
    let stop = () => {};
    void startPromptWatch(userID, locks, onBadge, setShown, () => !ended).then(started => {
      if (!started) return;
      if (ended) return started.stop();
      watched.current = started;
      stop = started.stop;
    }).catch(() => undefined);
    return () => {
      ended = true;
      stop();
      watched.current = null;
      onBadge(0);
    };
  }, [userID]);

  if (!shown.length || !watched.current) return null;
  const { scope, capability } = watched.current;
  // Every way out dismisses these requests in every tab until they expire.
  const close = () => {
    setShown([]);
    void dismissTransfers(scope, shown).catch(() => undefined);
  };
  return <TransferDialog
    count={shown.length}
    onClose={close}
    onReview={() => { close(); onReview(); }}
    onDeny={() => {
      close();
      for (const p of shown) void endTransfer(p.id, capability).catch(() => undefined);
    }}
  />;
}
