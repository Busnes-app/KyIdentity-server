// The approval popup's poller (docs/KEYRING.md "Approve a new device"). One visible
// tab per device and account polls, elected with a Web Lock; it stops when hidden.
import { ApiError } from './api';
import type { ListedTransfer } from './keyringAPI';

export const watchInterval = 5_000;
const maxBackoff = 64; // times the interval

export type WatchDeps = {
  locks: Pick<LockManager, 'request'>;
  lockName: string;
  list: () => Promise<ListedTransfer[]>;
  visible: () => boolean;
  onVisibilityChange: (listener: () => void) => () => void;
  sleep: (ms: number, signal: AbortSignal) => Promise<void>;
  random: () => number;
  /** Takes the pending list and shows a dialog or the badge. */
  seen: (pending: ListedTransfer[]) => Promise<void>;
};

/** Starts watching; returns a function that stops for good. */
export function watchTransfers(deps: WatchDeps): () => void {
  let leader: AbortController | null = null;
  let stopped = false;

  const poll = async (signal: AbortSignal) => {
    let failures = 0;
    while (!signal.aborted && deps.visible()) {
      try {
        await deps.seen(await deps.list());
        failures = 0;
      } catch (err) {
        // A revoked device or ended session will not recover by polling.
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          stop();
          return;
        }
        failures += 1;
      }
      const delay = watchInterval * Math.min(2 ** failures, maxBackoff) * (0.8 + 0.4 * deps.random());
      await deps.sleep(delay, signal).catch(() => undefined);
    }
  };

  const start = () => {
    if (stopped || !deps.visible() || (leader && !leader.signal.aborted)) return;
    const current = new AbortController();
    leader = current;
    // Waiting for the lock is abandoned when this tab is hidden, so hidden tabs never queue.
    deps.locks.request(deps.lockName, { signal: current.signal }, () => poll(current.signal))
      .catch(() => undefined)
      .finally(() => { if (leader === current) leader = null; });
  };

  const unsubscribe = deps.onVisibilityChange(() => {
    if (deps.visible()) start();
    else leader?.abort();
  });

  function stop() {
    stopped = true;
    leader?.abort();
    unsubscribe();
  }

  start();
  return stop;
}
