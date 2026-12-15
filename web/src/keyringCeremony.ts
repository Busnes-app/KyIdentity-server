// Approval bookkeeping a trusted browser shares across its tabs, per device and account
// (docs/KEYRING.md "Approve a new device"): the ceremony limit, the warning after a
// ceremony ends unexpectedly, and the approval popup's pacing and dismissals. Each
// change is one IndexedDB readwrite transaction, so tabs never race past the limit.
import { keyringScope } from './keyringCrypto';
import type { RingContext } from './keyringCrypto';

const minute = 60_000;
export const ceremonyWindow = 10 * minute;
export const ceremonyLimit = 3;
export const dialogGap = 10 * minute;

type Account = {
  scope: string;
  lastSeen: number; // the latest clock reading, so a clock moved back never shortens a wait
  starts: number[];
  cooldownUntil: number;
  active: Record<string, number>; // ceremonies under way: transfer ID -> its expiry
  started?: Record<string, number>; // ceremonies under way: transfer ID -> its counted start
  warning: boolean;
  lastDialogAt: number;
  dismissed: Record<string, number>; // transfer ID -> its expiry
};

export class CeremonyLimit extends Error {
  constructor(readonly retryAt: number) {
    super(`This browser has reviewed ${ceremonyLimit} requests in 10 minutes. Wait until ${new Date(retryAt).toLocaleTimeString()} before reviewing another.`);
  }
}

export function ceremonyScope(deviceID: string, context: RingContext) {
  return JSON.stringify([deviceID, ...keyringScope(context)]);
}

const isTimes = (v: unknown): v is Record<string, number> =>
  typeof v === 'object' && v !== null && !Array.isArray(v) && Object.values(v).every(Number.isFinite);

function account(scope: string, value: unknown): Account {
  const a = value as Partial<Account> | undefined;
  if (a && a.scope === scope && Number.isFinite(a.lastSeen) && Array.isArray(a.starts) && a.starts.every(Number.isFinite) &&
      Number.isFinite(a.cooldownUntil) && isTimes(a.active) && (a.started === undefined || isTimes(a.started)) &&
      typeof a.warning === 'boolean' &&
      Number.isFinite(a.lastDialogAt) && isTimes(a.dismissed)) return a as Account;
  return { scope, lastSeen: 0, starts: [], cooldownUntil: 0, active: {}, warning: false, lastDialogAt: 0, dismissed: {} };
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('kyidentity-keyring-approvals', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('accounts', { keyPath: 'scope' });
    request.onsuccess = () => resolve(request.result);
    request.onblocked = () => reject(new Error('Close other tabs and try again.'));
    request.onerror = () => reject(new Error('This browser could not open its keyring storage.'));
  });
}

/** Reads, changes and writes one account record in a single readwrite transaction. */
async function update<T>(scope: string, change: (a: Account, now: number) => T): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction('accounts', 'readwrite');
      const store = tx.objectStore('accounts');
      let result: T;
      const read = store.get(scope);
      read.onsuccess = () => {
        const a = account(scope, read.result);
        const now = Math.max(Date.now(), a.lastSeen);
        a.lastSeen = now;
        result = change(a, now);
        store.put(a);
      };
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(new Error('This browser could not save its keyring approvals.'));
    });
  } finally {
    db.close();
  }
}

/**
 * Counts a ceremony before this browser sends its nonce. Refused once three started in
 * the last ten minutes; the refusal lasts ten minutes from the third.
 */
export async function reserveCeremony(scope: string, id: string, expiresAt: number) {
  const retryAt = await update(scope, (a, now) => {
    a.starts = a.starts.filter(t => t > now - ceremonyWindow);
    if (a.cooldownUntil > now) return a.cooldownUntil;
    if (a.starts.length >= ceremonyLimit) return a.starts[0] + ceremonyWindow;
    a.starts.push(now);
    a.active[id] = expiresAt;
    (a.started ??= {})[id] = now;
    if (a.starts.length >= ceremonyLimit) a.cooldownUntil = now + ceremonyWindow;
    return 0;
  });
  if (retryAt) throw new CeremonyLimit(retryAt);
}

/** Ends a ceremony; warn when it ended any way but a completed approval. */
export function finishCeremony(scope: string, id: string, warn: boolean) {
  return update(scope, a => {
    delete a.active[id];
    delete a.started?.[id];
    if (warn) a.warning = true;
  });
}

/**
 * Ends a ceremony that never sent its nonce because another browser already took the
 * request or it ended. No number was shown, so it neither counts nor warns.
 */
export function releaseCeremony(scope: string, id: string) {
  return update(scope, a => {
    const start = a.started?.[id];
    delete a.active[id];
    delete a.started?.[id];
    if (start === undefined) return;
    const i = a.starts.indexOf(start);
    if (i >= 0) a.starts.splice(i, 1);
    // The cooldown this start began lifts with it.
    if (a.cooldownUntil === start + ceremonyWindow && a.starts.length < ceremonyLimit) a.cooldownUntil = 0;
  });
}

export function clearCeremonyWarning(scope: string) {
  return update(scope, a => { a.warning = false; });
}

/**
 * The warning and any cooldown. A ceremony no tab is running (a reload or crash in the
 * middle) counts as one that ended unexpectedly.
 */
export async function ceremonyStatus(scope: string, running: (id: string) => Promise<boolean>) {
  const active = await update(scope, a => Object.keys(a.active));
  const orphans: string[] = [];
  for (const id of active) if (!await running(id)) orphans.push(id);
  return update(scope, (a, now) => {
    for (const id of orphans) {
      if (id in a.active) {
        delete a.active[id];
        delete a.started?.[id];
        a.warning = true;
      }
    }
    return { warning: a.warning, cooldownUntil: a.cooldownUntil > now ? a.cooldownUntil : 0 };
  });
}

type Listed = { id: string; expires_at: number };

/**
 * The requests the popup may show now: those not dismissed, at most once every ten
 * minutes per device and account. Showing one never counts as a ceremony.
 */
export function noteForDialog(scope: string, pending: Listed[]) {
  return update(scope, (a, now) => {
    for (const [id, until] of Object.entries(a.dismissed)) if (until <= now) delete a.dismissed[id];
    const fresh = pending.filter(p => !(p.id in a.dismissed)).map(p => p.id);
    if (!fresh.length || now - a.lastDialogAt < dialogGap) return [];
    a.lastDialogAt = now;
    return fresh;
  });
}

/** Dismissed requests stay dismissed in every tab until they expire. */
export function dismissTransfers(scope: string, pending: Listed[]) {
  return update(scope, a => {
    for (const p of pending) a.dismissed[p.id] = p.expires_at * 1000;
  });
}

/** Whether another tab holds the named ceremony lock. */
export function lockHeld(locks: LockManager, name: string) {
  return locks.request(name, { ifAvailable: true }, lock => lock === null);
}

export const ceremonyLock = (scope: string, id: string) => `kyidentity-transfer-ceremony:${scope}:${id}`;
