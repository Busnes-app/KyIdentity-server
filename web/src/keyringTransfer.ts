// The two sides of a KYT3 approval (docs/KEYRING.md "Approve a new device"). Both
// enforce the ordering themselves: a relaying server is not trusted to.
import { ApiError } from './api';
import {
  acceptReveal, approverNonce, approverSAS, encodeKeyringBytes, newTransferRequest, openTransfer, pinApproverNonce,
  pinListedTransfer, requesterSAS, TransferTampered, wipeTransfer,
} from './keyringCrypto';
import type { ApproverTransfer, RingContext } from './keyringCrypto';
import {
  claimTransfer, endTransfer, readReveal, requestTransfer, revealTransfer, setTransferNonce, transferStatus,
  TRANSFER_DENIED, TRANSFER_ENDED, TRANSFER_EXPIRED,
} from './keyringAPI';
import type { ListedTransfer } from './keyringAPI';

export const pollInterval = 2_500;

export function sleep(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) return reject(signal.reason);
    const timer = setTimeout(() => { signal.removeEventListener('abort', stop); resolve(); }, ms);
    const stop = () => { clearTimeout(timer); reject(signal.reason); };
    signal.addEventListener('abort', stop, { once: true });
  });
}

// A request the server no longer has, or a move it refused, means the request ended.
async function orEnded<T>(work: Promise<T>): Promise<T> {
  try {
    return await work;
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.status === 409)) throw new Error(TRANSFER_ENDED);
    throw err;
  }
}

export const requesterAPI = {
  request: requestTransfer,
  status: transferStatus,
  reveal: revealTransfer,
  claim: claimTransfer,
  cancel: (id: string) => endTransfer(id),
};

export type RequesterUpdate = { kind: 'waiting' } | { kind: 'sas'; sas: string };

/**
 * The new browser: request, wait for the approver's nonce, reveal, show the number,
 * then run beforeClaim, claim and open the root key. Any change to a pinned value ends
 * the request.
 */
export async function runRequester(context: RingContext, {
  signal, onUpdate, beforeClaim = async () => undefined, api = requesterAPI, wait = sleep,
}: {
  signal: AbortSignal;
  onUpdate: (update: RequesterUpdate) => void;
  // Runs once approved, before the claim spends the approval: a step-up that is
  // cancelled here leaves the approval unclaimed, to expire unopened.
  beforeClaim?: () => Promise<void>;
  api?: typeof requesterAPI;
  wait?: typeof sleep;
}): Promise<Uint8Array<ArrayBuffer>> {
  const pending = await newTransferRequest(context);
  let sent = false;
  let revealed = false;
  let approved = false;
  try {
    await api.request({ keyring_version: context.keyring_version, id: pending.id, recipient_key: pending.recipient_key, commit: pending.commit });
    sent = true;
    onUpdate({ kind: 'waiting' });
    for (;;) {
      signal.throwIfAborted();
      const status = await orEnded(api.status(pending.id));
      if (status.state === 'denied') throw new Error(TRANSFER_DENIED);
      if (status.state === 'expired') throw new Error(TRANSFER_EXPIRED);
      if (status.state === 'cancelled') throw new Error(TRANSFER_ENDED);
      if (status.state !== 'pending') {
        pinApproverNonce(pending, status.n_a ?? '', status.vk_a ?? '');
        if (!revealed) {
          // Reveal only after pinning the first n_A, and only from nonce_set.
          if (status.state !== 'nonce_set') throw new TransferTampered();
          const sas = await requesterSAS(pending);
          await orEnded(api.reveal(pending.id, encodeKeyringBytes(pending.nN)));
          revealed = true;
          onUpdate({ kind: 'sas', sas });
        }
        if (status.state === 'approved') {
          approved = true;
          await beforeClaim();
          signal.throwIfAborted();
          return await openTransfer(pending, await orEnded(api.claim(pending.id)));
        }
      }
      await wait(pollInterval, signal);
    }
  } catch (err) {
    // A failure once approved also cancels: the server keeps an approved request live,
    // and it would hold this session's one request slot until it expired.
    if (sent && (approved || signal.aborted || err instanceof TransferTampered)) await api.cancel(pending.id).catch(() => undefined);
    if (err instanceof TransferTampered) throw new Error('That request ended unexpectedly. Start again from this browser.');
    throw err;
  } finally {
    wipeTransfer(pending);
  }
}

export const approverAPI = {
  nonce: setTransferNonce,
  reveal: readReveal,
  deny: (id: string, capability: string) => endTransfer(id, capability),
};

export type Ceremony = {
  reserve: (id: string, expiresAt: number) => Promise<void>;
  finish: (id: string, warn: boolean) => Promise<void>;
  release: (id: string) => Promise<void>;
};

/**
 * The trusted browser, after the user chose a listed request: reserve a ceremony, send
 * n_A, wait for n_N and check it against the pinned commitment, then let the user
 * compare the numbers. seal runs only after the user approves a matching number.
 */
export async function runApprover(context: RingContext, entry: ListedTransfer, {
  capability, ceremony, signal, decide, seal, retry = () => false, api = approverAPI, wait = sleep,
}: {
  capability: string;
  ceremony: Ceremony;
  signal: AbortSignal;
  decide: (sas: string) => Promise<'approve' | 'deny'>;
  seal: (approval: ApproverTransfer) => Promise<void>;
  retry?: (err: unknown) => boolean;
  api?: typeof approverAPI;
  wait?: typeof sleep;
}): Promise<'approved' | 'denied' | 'elsewhere'> {
  const approval = pinListedTransfer(context, entry);
  try {
    await ceremony.reserve(entry.id, entry.expires_at * 1000);
  } catch (err) {
    wipeTransfer(approval);
    throw err;
  }
  let warn = true;
  let refused = false;
  try {
    try {
      await api.nonce(entry.id, await approverNonce(approval), capability);
    } catch (err) {
      // The server refused n_A: another trusted browser took the request first, or it
      // ended. Any other failure may have bound n_A, so it still counts and warns.
      refused = err instanceof ApiError && (err.status === 404 || err.status === 409);
      if (refused) return 'elsewhere';
      throw err;
    }
    for (;;) {
      signal.throwIfAborted();
      try {
        await acceptReveal(approval, await api.reveal(entry.id, capability));
        break;
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 409)) throw err;
      }
      await wait(pollInterval, signal);
    }
    const sas = await approverSAS(approval);
    for (;;) {
      if (await decide(sas) === 'deny') {
        await orEnded(api.deny(entry.id, capability));
        return 'denied';
      }
      try {
        await seal(approval);
        warn = false;
        return 'approved';
      } catch (err) {
        if (!retry(err)) throw err;
      }
    }
  } catch (err) {
    if (err instanceof TransferTampered) await api.deny(entry.id, capability).catch(() => undefined);
    throw err;
  } finally {
    wipeTransfer(approval);
    await (refused ? ceremony.release(entry.id) : ceremony.finish(entry.id, warn)).catch(() => undefined);
  }
}
