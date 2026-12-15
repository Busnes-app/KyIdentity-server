import './pqTestSetup';
import { readFileSync, writeFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import {
  acceptReveal, approverSAS, decodeKeyringBytes, encodeKeyringBytes, newKeyringSecret, newTransferRequest, openTransfer,
  pinApproverNonce, pinListedTransfer, requesterSAS, sealTransfer, transferCommit, transferSAS, transferTranscript,
  TransferTampered,
} from './keyringCrypto';
import type { ApproverTransfer, RingContext } from './keyringCrypto';
import { sealXwing } from './pqCrypto';
import { claimTransfer, listTransfers, readReveal, transferStatus, TRANSFER_DENIED, TRANSFER_ENDED, TRANSFER_EXPIRED } from './keyringAPI';
import type { ListedTransfer, TransferState } from './keyringAPI';
import { runApprover, runRequester } from './keyringTransfer';
import type { approverAPI, Ceremony, requesterAPI } from './keyringTransfer';

const vectorsURL = new URL('../../internal/api/testdata/keyring_kyt3.json', import.meta.url);
const vectors = JSON.parse(readFileSync(vectorsURL, 'utf8'));
const bytes = (s: string) => decodeKeyringBytes(s, Math.floor(s.length * 6 / 8));

const context: RingContext = vectors.context;
const tick = () => new Promise<void>(resolve => setTimeout(resolve, 0));
const never = new AbortController().signal;

async function until(check: () => boolean) {
  for (let i = 0; i < 2000 && !check(); i += 1) await tick();
  if (!check()) throw new Error('timed out');
}

type Row = { state: TransferState; recipient_key: string; commit: string; n_a?: string; n_n?: string; sealed?: string };

/** An honest server holding one account's transfers, as the store does. */
function honestServer() {
  const rows = new Map<string, Row>();
  const row = (id: string) => {
    const r = rows.get(id);
    if (!r) throw new ApiError(404, {});
    return r;
  };
  const move = (id: string, from: TransferState[], to: TransferState) => {
    const r = row(id);
    if (!from.includes(r.state)) throw new ApiError(409, {});
    r.state = to;
    return r;
  };
  const requester: typeof requesterAPI = {
    request: async body => { rows.set(body.id, { state: 'pending', recipient_key: body.recipient_key, commit: body.commit }); return 0; },
    status: async id => {
      const r = row(id);
      return r.n_a ? { state: r.state, n_a: r.n_a } : { state: r.state };
    },
    reveal: async (id, nN) => { move(id, ['nonce_set'], 'revealed').n_n = nN; return null; },
    claim: async id => {
      const r = move(id, ['approved'], 'approved');
      rows.delete(id);
      return { sender_key: 'xwing:1', sealed: r.sealed! };
    },
    cancel: async id => { const r = move(id, ['pending', 'nonce_set', 'revealed', 'approved'], 'cancelled'); delete r.sealed; return null; },
  };
  const approver: typeof approverAPI = {
    nonce: async (id, nA) => { move(id, ['pending'], 'nonce_set').n_a = nA; return null; },
    reveal: async id => {
      const r = row(id);
      if (r.state === 'nonce_set') throw new ApiError(409, {});
      if (r.state !== 'revealed') throw new ApiError(404, {});
      return r.n_n!;
    },
    deny: async id => { move(id, ['pending', 'nonce_set', 'revealed'], 'denied'); return null; },
  };
  const list = (): ListedTransfer[] => [...rows].filter(([, r]) => r.state === 'pending')
    .map(([id, r]) => ({ id, recipient_key: r.recipient_key, commit: r.commit, signed_in_at: 1, expires_at: 2_000_000_000 }));
  const approve = (id: string, sealed: string) => { move(id, ['revealed'], 'approved').sealed = sealed; };
  return { rows, requester, approver, list, approve };
}

const ceremony = (): Ceremony & { finished: (boolean | 'released')[] } => {
  const finished: (boolean | 'released')[] = [];
  return {
    finished, reserve: async () => undefined,
    finish: async (_id, warn) => { finished.push(warn); },
    release: async () => { finished.push('released'); },
  };
};

/** Runs both browsers. approverView rewrites what the approver lists and reads. */
async function ceremonyRun(opts: {
  server?: ReturnType<typeof honestServer>;
  approverContext?: RingContext;
  entry?: (e: ListedTransfer) => ListedTransfer | Promise<ListedTransfer>;
  approver?: (api: typeof approverAPI) => typeof approverAPI;
  requester?: (api: typeof requesterAPI) => typeof requesterAPI;
  beforeClaim?: () => Promise<void>;
} = {}) {
  const server = opts.server ?? honestServer();
  const root = newKeyringSecret();
  const requesterSASes: string[] = [];
  const requesterRun = runRequester(context, {
    signal: never, wait: tick, api: opts.requester ? opts.requester(server.requester) : server.requester,
    onUpdate: u => { if (u.kind === 'sas') requesterSASes.push(u.sas); }, beforeClaim: opts.beforeClaim,
  });
  requesterRun.catch(() => undefined);
  await until(() => server.list().length === 1);
  const entry = await (opts.entry ?? (e => e))(server.list()[0]);
  let approverShown = '';
  const seals: ApproverTransfer[] = [];
  const done = ceremony();
  const approverRun = runApprover(opts.approverContext ?? context, entry, {
    capability: 'cap', ceremony: done, signal: never, wait: tick,
    api: opts.approver ? opts.approver(server.approver) : server.approver,
    decide: async sas => {
      approverShown = sas;
      await until(() => requesterSASes.length > 0);
      return requesterSASes[0] === sas ? 'approve' : 'deny';
    },
    seal: async approval => {
      seals.push(approval);
      server.approve(entry.id, (await sealTransfer(approval, root)).sealed);
    },
  });
  approverRun.catch(() => undefined);
  const settled = await Promise.allSettled([requesterRun, approverRun]);
  return { root, settled, seals, approverShown, requesterSASes, finished: done.finished, server };
}

describe('KYT3 vectors through the real WASM', () => {
  it('matches the Go transcript, commitment, SAS vectors and packets', async () => {
    const T = transferTranscript(context, vectors.id, vectors.recipient);
    expect(Buffer.from(T).toString('hex')).toBe(vectors.transcript_hex);
    const nN = bytes(vectors.n_n), nA = bytes(vectors.n_a);
    expect(await transferCommit(T, nN)).toBe(vectors.commit);
    expect(await transferSAS(T, nN, nA)).toBe(vectors.sas);
    for (const v of vectors.sas_vectors) expect(await transferSAS(T, bytes(v.n_n), bytes(v.n_a))).toBe(v.sas);
    expect(vectors.sas_vectors.find((v: { name: string }) => v.name === 'zero-leading').sas).toBe('000042');

    if (process.env.KYT3_WRITE_VECTORS === '1') {
      const info = new Uint8Array([...new TextEncoder().encode('kyidentity/keyring-transfer/3\0'), ...T, 0, ...nN, ...nA]);
      const sealed = await sealXwing(bytes(vectors.recipient), info, T, bytes(vectors.msg));
      vectors.browser_transfer = { sender_key: 'xwing:1', sealed: encodeKeyringBytes(sealed) };
      writeFileSync(vectorsURL, JSON.stringify(vectors, null, 2) + '\n');
    }
    const pending = { id: vectors.id, recipient_key: vectors.recipient, commit: vectors.commit, transcript: T, nN, nA, privateKey: bytes(vectors.seed) };
    for (const packet of [vectors.go_transfer, vectors.browser_transfer]) {
      expect(await openTransfer({ ...pending }, packet)).toEqual(bytes(vectors.msg));
    }
  });

  it('changing T, n_N or n_A changes the SAS and the HPKE info, so opening fails', async () => {
    const T = transferTranscript(context, vectors.id, vectors.recipient);
    const nN = bytes(vectors.n_n), nA = bytes(vectors.n_a);
    const otherT = transferTranscript({ ...context, org_id: 'org-B' }, vectors.id, vectors.recipient);
    const pending = { id: vectors.id, recipient_key: vectors.recipient, commit: vectors.commit, transcript: T, nN, nA, privateKey: bytes(vectors.seed) };
    for (const [t, n, a] of [[otherT, nN, nA], [T, nA, nA], [T, nN, nN]] as const) {
      expect(await transferSAS(t, n, a)).not.toBe(vectors.sas);
      await expect(openTransfer({ ...pending, transcript: t, nN: n, nA: a }, vectors.go_transfer)).rejects.toThrow();
    }
  });

  it('a relay collision is exactly the 1-in-10^6 case: matching numbers, and the SRK sealed to the relay', async () => {
    const relayT = transferTranscript(context, vectors.id, vectors.relay.recipient);
    const realT = transferTranscript(context, vectors.id, vectors.recipient);
    const nA = bytes(vectors.n_a), nX = bytes(vectors.relay.n_x), nY = bytes(vectors.relay.n_y);
    expect(await transferSAS(relayT, nX, nA)).toBe(vectors.relay.sas);
    expect(await transferSAS(realT, bytes(vectors.n_n), nY)).toBe(vectors.relay.sas);
    const relayCommit = await transferCommit(relayT, nX);
    const approval = pinListedTransfer(context, { id: vectors.id, recipient_key: vectors.relay.recipient, commit: relayCommit });
    approval.nA.set(nA);
    await acceptReveal(approval, vectors.relay.n_x);
    expect(await approverSAS(approval)).toBe(vectors.relay.sas);
    const stolen = newKeyringSecret();
    const packet = await sealTransfer(approval, stolen);
    const relay = { id: vectors.id, recipient_key: vectors.relay.recipient, commit: relayCommit, transcript: relayT, nN: nX, nA, privateKey: bytes(vectors.relay.seed) };
    expect(await openTransfer(relay, packet)).toEqual(stolen);
  });
});

describe('KYT3 ceremony', () => {
  afterEach(() => { vi.restoreAllMocks(); });

  it('both browsers derive the same number and the new browser opens the root', async () => {
    const run = await ceremonyRun();
    expect(run.settled.map(s => s.status)).toEqual(['fulfilled', 'fulfilled']);
    expect(run.requesterSASes).toEqual([run.approverShown]);
    expect(run.approverShown).toMatch(/^\d{6}$/);
    expect((run.settled[0] as PromiseFulfilledResult<Uint8Array>).value).toEqual(run.root);
    expect(run.finished).toEqual([false]);
  });

  it('a relay that substitutes keys on both legs shows different numbers, and nothing is sealed', async () => {
    // Deterministic randomness, so the 1-in-10^6 collision cannot make this flaky.
    let state = 0x9e3779b9;
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(array => {
      const view = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
      for (let i = 0; i < view.length; i += 1) {
        state ^= state << 13; state ^= state >>> 17; state ^= state << 5;
        view[i] = state & 0xff;
      }
      return array;
    });
    let uuid = 0;
    vi.spyOn(globalThis.crypto, 'randomUUID').mockImplementation(() => `00000000-0000-4000-8000-${String(++uuid).padStart(12, '0')}`);

    // The relay's own key X and nonce n_X; n_Y is fixed before the new browser reveals.
    const relayKey = (await newTransferRequest(context)).recipient_key;
    const nX = newKeyringSecret();
    const nY = encodeKeyringBytes(newKeyringSecret());
    let nA = '';
    const run = await ceremonyRun({
      // To the approver the relay plays the new browser; to the new browser it plays the approver.
      entry: async e => ({ ...e, recipient_key: relayKey, commit: await transferCommit(transferTranscript(context, e.id, relayKey), nX) }),
      approver: api => ({
        ...api,
        nonce: async (id, value, cap) => { nA = value; return api.nonce(id, nY, cap); },
        reveal: async (id, cap) => { await api.reveal(id, cap); return encodeKeyringBytes(nX); },
      }),
    });
    expect(nA).not.toBe('');
    expect(run.requesterSASes).toHaveLength(1);
    expect(run.approverShown).not.toBe(run.requesterSASes[0]);
    expect(run.seals).toHaveLength(0);
    expect(run.settled.map(s => s.status)).toEqual(['rejected', 'fulfilled']);
    expect((run.settled[1] as PromiseFulfilledResult<string>).value).toBe('denied');
    expect(run.finished).toEqual([true]);
  });

  // Each pinned field the server could change: every change aborts, with no seal.
  it.each([
    ['a changed recipient_key', { entry: (e: ListedTransfer) => ({ ...e, recipient_key: vectors.relay.recipient }) }],
    ['a changed commitment', { entry: (e: ListedTransfer) => ({ ...e, commit: vectors.commit }) }],
    ['a different T (account coordinates)', { approverContext: { ...context, org_id: 'org-other' } }],
    ['a revealed n_N that fails the commitment', {
      approver: (api: typeof approverAPI) => ({ ...api, reveal: async (id: string, cap: string) => { await api.reveal(id, cap); return vectors.n_n; } }),
    }],
  ])('%s aborts before any seal', async (_name, opts) => {
    const run = await ceremonyRun(opts);
    expect(run.seals).toHaveLength(0);
    expect(run.settled[1].status).toBe('rejected');
    expect((run.settled[1] as PromiseRejectedResult).reason).toBeInstanceOf(TransferTampered);
    expect(run.approverShown).toBe('');
    expect(run.finished).toEqual([true]);
    // The approver ended the transfer, so the new browser hears it was denied.
    expect(run.settled[0].status).toBe('rejected');
  });

  it.each([
    ['loses the binding race (409)', async (server: ReturnType<typeof honestServer>, id: string) => { await server.approver.nonce(id, 'first', 'cap'); }],
    ['finds the request gone (404)', async (server: ReturnType<typeof honestServer>, id: string) => { server.rows.delete(id); }],
  ])('a trusted browser that %s ends quietly, uncounted', async (_name, before) => {
    const server = honestServer();
    const pending = await newTransferRequest(context);
    await server.requester.request({ keyring_version: context.keyring_version, id: pending.id, recipient_key: pending.recipient_key, commit: pending.commit });
    const entry = server.list()[0];
    await before(server, entry.id);
    const late = ceremony();
    const decide = vi.fn();
    const outcome = await runApprover(context, entry, {
      capability: 'cap', ceremony: late, signal: never, wait: tick, api: server.approver, decide, seal: vi.fn(),
    });
    expect(outcome).toBe('elsewhere');
    expect(decide).not.toHaveBeenCalled();
    expect(late.finished).toEqual(['released']);
  });

  it('a second, different n_A ends the new browser’s request for good', async () => {
    let nonces = 0;
    const cancelled: string[] = [];
    const reveals: string[] = [];
    const claims: string[] = [];
    const run = await ceremonyRun({
      requester: api => ({
        ...api,
        // The first poll carrying n_A is honest; the next carries a different one.
        status: async id => {
          const s = await api.status(id);
          if (!s.n_a) return s;
          nonces += 1;
          return nonces > 1 ? { ...s, n_a: vectors.n_a } : s;
        },
        reveal: async (id, nN) => { reveals.push(nN); return api.reveal(id, nN); },
        claim: async id => { claims.push(id); return api.claim(id); },
        cancel: async id => { cancelled.push(id); return api.cancel(id); },
      }),
    });
    expect(run.settled[0].status).toBe('rejected');
    expect(String((run.settled[0] as PromiseRejectedResult).reason)).toContain('ended unexpectedly');
    expect(reveals).toHaveLength(1);
    expect(cancelled).toHaveLength(1);
    expect(claims).toHaveLength(0);
  });

  it('the new browser refuses a reveal step it did not take, and never shows a number before both nonces', async () => {
    const onUpdate = vi.fn();
    const api: typeof requesterAPI = {
      request: async () => 0,
      status: async () => ({ state: 'revealed', n_a: vectors.n_a }),
      reveal: vi.fn(async () => null), claim: vi.fn(), cancel: vi.fn(async () => null),
    };
    await expect(runRequester(context, { signal: never, wait: tick, api, onUpdate })).rejects.toThrow(/ended unexpectedly/);
    expect(api.reveal).not.toHaveBeenCalled();
    expect(api.claim).not.toHaveBeenCalled();
    expect(onUpdate.mock.calls.map(c => c[0].kind)).toEqual(['waiting']);
    expect(api.cancel).toHaveBeenCalledOnce();
  });

  it('says honestly how a request ended: denied, expired or missing', async () => {
    const outcomes: [() => Promise<{ state: TransferState }>, string][] = [
      [async () => ({ state: 'denied' }), TRANSFER_DENIED],
      [async () => ({ state: 'expired' }), TRANSFER_EXPIRED],
      [async () => ({ state: 'cancelled' }), TRANSFER_ENDED],
      [async () => { throw new ApiError(404, {}); }, TRANSFER_ENDED],
    ];
    for (const [status, message] of outcomes) {
      const api: typeof requesterAPI = { request: async () => 0, status, reveal: vi.fn(), claim: vi.fn(), cancel: vi.fn(async () => null) };
      await expect(runRequester(context, { signal: never, wait: tick, api, onUpdate: () => undefined })).rejects.toThrow(message);
    }
    expect(TRANSFER_ENDED).not.toMatch(/denied/i);
  });

  it('a step-up refused before the claim never claims, and cancels so the browser can start again', async () => {
    const server = honestServer();
    const claim = vi.fn(server.requester.claim);
    const order: string[] = [];
    const refused = new Error('cancelled');
    const run = await ceremonyRun({
      server,
      requester: api => ({
        ...api,
        claim: async id => { order.push('claim'); return claim(id); },
        cancel: async id => { order.push('cancel'); return api.cancel(id); },
      }),
      beforeClaim: async () => { order.push('step-up'); throw refused; },
    });
    expect(run.settled[0].status).toBe('rejected');
    expect((run.settled[0] as PromiseRejectedResult).reason).toBe(refused);
    expect(order).toEqual(['step-up', 'cancel']);
    expect(claim).not.toHaveBeenCalled();
    // The approved request is cancelled and its packet wiped.
    expect([...server.rows.values()].map(r => [r.state, r.sealed])).toEqual([['cancelled', undefined]]);
  });

  it('a claim that fails after approval cancels the request too', async () => {
    const order: string[] = [];
    const run = await ceremonyRun({
      requester: api => ({
        ...api,
        claim: async () => { order.push('claim'); throw new TypeError('Failed to fetch'); },
        cancel: async id => { order.push('cancel'); return api.cancel(id); },
      }),
    });
    expect(run.settled[0].status).toBe('rejected');
    expect(order).toEqual(['claim', 'cancel']);
  });

  it('the step-up runs once, after approval and before the claim', async () => {
    const order: string[] = [];
    const run = await ceremonyRun({
      requester: api => ({ ...api, claim: async id => { order.push('claim'); return api.claim(id); } }),
      beforeClaim: async () => { order.push('step-up'); },
    });
    expect(run.settled.map(s => s.status)).toEqual(['fulfilled', 'fulfilled']);
    expect(order).toEqual(['step-up', 'claim']);
  });

  it('cancelling the new browser’s wait cancels its request on the server', async () => {
    const controller = new AbortController();
    const api: typeof requesterAPI = {
      request: async () => 0, status: async () => ({ state: 'pending' }), reveal: vi.fn(), claim: vi.fn(), cancel: vi.fn(async () => null),
    };
    const running = runRequester(context, { signal: controller.signal, wait: tick, api, onUpdate: () => undefined });
    await tick();
    controller.abort();
    await expect(running).rejects.toBeDefined();
    expect(api.cancel).toHaveBeenCalledOnce();
  });

  it('refuses a failing commitment and a second, different n_N', async () => {
    const pending = await newTransferRequest(context);
    const approval = pinListedTransfer(context, pending);
    await expect(acceptReveal(approval, encodeKeyringBytes(newKeyringSecret()))).rejects.toBeInstanceOf(TransferTampered);
    await acceptReveal(approval, encodeKeyringBytes(pending.nN));
    await expect(approverSAS(approval)).resolves.toMatch(/^\d{6}$/);
    pinApproverNonce(pending, encodeKeyringBytes(approval.nA));
    expect(await requesterSAS(pending)).toBe(await approverSAS(approval));
    expect(() => pinApproverNonce(pending, encodeKeyringBytes(newKeyringSecret()))).toThrow(TransferTampered);
  });

  it('builds T from local context and pins only id, key and commitment from the list', async () => {
    const pending = await newTransferRequest(context);
    const approval = pinListedTransfer(context, { id: pending.id, recipient_key: pending.recipient_key, commit: pending.commit });
    expect(approval.transcript).toEqual(transferTranscript(context, pending.id, pending.recipient_key));
    expect(() => pinListedTransfer(context, { ...pending, id: 'not-a-uuid' })).toThrow();
    expect(() => pinListedTransfer(context, { ...pending, commit: pending.commit + 'A' })).toThrow();
    expect(() => pinListedTransfer(context, { ...pending, recipient_key: pending.recipient_key.slice(1) })).toThrow();
  });
});

describe('KYT3 response parsing', () => {
  afterEach(() => { vi.unstubAllGlobals(); });
  const serve = (body: unknown) => vi.stubGlobal('fetch', vi.fn(async (path: string) =>
    new Response(JSON.stringify(path === '/api/auth/csrf' ? { csrfToken: 'c' } : body), { status: 200 })));
  const good = encodeKeyringBytes(new Uint8Array(32));
  const entry = { id: '00000000-0000-4000-8000-000000000001', recipient_key: vectors.recipient, commit: good, signed_in_at: 1, expires_at: 2 };

  it('accepts exactly the documented fields', async () => {
    serve({ transfers: [entry] });
    expect(await listTransfers('cap')).toEqual([entry]);
    serve({ state: 'nonce_set', n_a: good });
    expect(await transferStatus(entry.id)).toEqual({ state: 'nonce_set', n_a: good });
    serve({ state: 'denied' });
    expect(await transferStatus(entry.id)).toEqual({ state: 'denied' });
    serve({ n_n: good });
    expect(await readReveal(entry.id, 'cap')).toBe(good);
  });

  it.each([
    ['list with an extra field', () => listTransfers('cap'), { transfers: [{ ...entry, org_id: 'org-B' }] }],
    ['list with a KYT2 request_mac', () => listTransfers('cap'), { transfers: [{ ...entry, request_mac: good }] }],
    ['list without a commitment', () => listTransfers('cap'), { transfers: [{ ...entry, commit: undefined }] }],
    ['list with a padded commitment', () => listTransfers('cap'), { transfers: [{ ...entry, commit: good + '=' }] }],
    ['list with a short key', () => listTransfers('cap'), { transfers: [{ ...entry, recipient_key: vectors.recipient.slice(1) }] }],
    ['list beside other fields', () => listTransfers('cap'), { transfers: [entry], user_id: 'other' }],
    ['status with an extra field', () => transferStatus(entry.id), { state: 'pending', recipient_key: vectors.recipient }],
    ['pending status with a nonce', () => transferStatus(entry.id), { state: 'pending', n_a: good }],
    ['nonce status without a nonce', () => transferStatus(entry.id), { state: 'nonce_set' }],
    ['status with a 31-byte nonce', () => transferStatus(entry.id), { state: 'revealed', n_a: encodeKeyringBytes(new Uint8Array(31)) }],
    ['status with a noncanonical nonce', () => transferStatus(entry.id), { state: 'revealed', n_a: good.slice(0, 42) + 'B' }],
    ['status with an unknown state', () => transferStatus(entry.id), { state: 'claimed' }],
    ['reveal with an extra field', () => readReveal(entry.id, 'cap'), { n_n: good, commit: good }],
    ['claim with an extra field', () => claimTransfer(entry.id), { sender_key: 'xwing:1', sealed: vectors.go_transfer.sealed, n_a: good }],
    ['claim in another format', () => claimTransfer(entry.id), { sender_key: 'p256', sealed: vectors.go_transfer.sealed }],
  ])('refuses %s', async (_name, call, body) => {
    serve(body);
    await expect(call()).rejects.toThrow();
  });
});
