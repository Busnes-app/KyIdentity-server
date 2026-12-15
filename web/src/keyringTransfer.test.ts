import './pqTestSetup';
import { readFileSync, writeFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './api';
import {
  acceptReveal, approverNonce, approverSAS, decodeKeyringBytes, encodeKeyringBytes, newKeyringSecret, newTransferRequest, openTransfer,
  pinApproverNonce, pinListedTransfer, requesterSAS, sealTransfer, transferCommit, transferSAS, transferTranscript,
  TransferTampered,
} from './keyringCrypto';
import type { ApproverTransfer, RingContext } from './keyringCrypto';
import { openXwing, sealXwing } from './pqCrypto';
import { claimTransfer, listTransfers, readReveal, transferStatus, TRANSFER_DENIED, TRANSFER_ENDED, TRANSFER_EXPIRED } from './keyringAPI';
import type { ListedTransfer, TransferState } from './keyringAPI';
import { runApprover, runRequester } from './keyringTransfer';
import type { approverAPI, Ceremony, requesterAPI } from './keyringTransfer';

// Pass-through spies: the real WASM and crypto run, and the tests see the calls and buffers.
vi.mock('./pqCrypto', async () => {
  const actual = await vi.importActual<typeof import('./pqCrypto')>('./pqCrypto');
  return { ...actual, openXwing: vi.fn(actual.openXwing) };
});
vi.mock('./keyringCrypto', async () => {
  const actual = await vi.importActual<typeof import('./keyringCrypto')>('./keyringCrypto');
  return { ...actual, newTransferRequest: vi.fn(actual.newTransferRequest), pinListedTransfer: vi.fn(actual.pinListedTransfer) };
});

const vectorsURL = new URL('../../internal/api/testdata/keyring_kyt3.json', import.meta.url);
const vectors = JSON.parse(readFileSync(vectorsURL, 'utf8'));
const bytes = (s: string) => decodeKeyringBytes(s, Math.floor(s.length * 6 / 8));

/** The labelled byte strings the spec defines, built here independently of keyringCrypto. */
function labelledBytes(label: string, transcript: Uint8Array, ...parts: Uint8Array[]) {
  return new Uint8Array([...new TextEncoder().encode(label), 0, ...transcript, 0, ...parts.flatMap(p => [...p])]);
}
const transferInfoBytes = (T: Uint8Array, nN: Uint8Array, nA: Uint8Array, vkA: Uint8Array) =>
  labelledBytes('kyidentity/keyring-transfer/3', T, nN, nA, vkA);

/** The vectors' approver signing key, from its Ed25519 seed (PKCS#8 wraps a raw seed). */
async function vectorSigner(seed: string) {
  const pkcs8 = new Uint8Array([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20, ...bytes(seed)]);
  const signingKey = await crypto.subtle.importKey('pkcs8', pkcs8, 'Ed25519', false, ['sign']);
  return { signingKey, vkA: bytes(vectors.vk_a) };
}

const context: RingContext = vectors.context;
const tick = () => new Promise<void>(resolve => setTimeout(resolve, 0));
const never = new AbortController().signal;

async function until(check: () => boolean) {
  for (let i = 0; i < 2000 && !check(); i += 1) await tick();
  if (!check()) throw new Error('timed out');
}

type Packet = { sender_key: string; sealed: string; signature: string };
type Row = { state: TransferState; recipient_key: string; commit: string; n_a?: string; vk_a?: string; n_n?: string; packet?: Packet };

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
      return r.n_a ? { state: r.state, n_a: r.n_a, vk_a: r.vk_a } : { state: r.state };
    },
    reveal: async (id, nN) => { move(id, ['nonce_set'], 'revealed').n_n = nN; return null; },
    claim: async id => {
      const r = move(id, ['approved'], 'approved');
      rows.delete(id);
      return r.packet!;
    },
    cancel: async id => { const r = move(id, ['pending', 'nonce_set', 'revealed', 'approved'], 'cancelled'); delete r.packet; return null; },
  };
  const approver: typeof approverAPI = {
    nonce: async (id, body) => { Object.assign(move(id, ['pending'], 'nonce_set'), body); return null; },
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
  const approve = (id: string, packet: Packet) => { move(id, ['revealed'], 'approved').packet = packet; };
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
      server.approve(entry.id, await sealTransfer(approval, root));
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
    const nN = bytes(vectors.n_n), nA = bytes(vectors.n_a), vkA = bytes(vectors.vk_a);
    expect(await transferCommit(T, nN)).toBe(vectors.commit);
    expect(await transferSAS(T, nN, nA, vkA)).toBe(vectors.sas);
    for (const v of vectors.sas_vectors) expect(await transferSAS(T, bytes(v.n_n), bytes(v.n_a), vkA)).toBe(v.sas);
    expect(vectors.sas_vectors.find((v: { name: string }) => v.name === 'zero-leading').sas).toBe('000042');

    if (process.env.KYT3_WRITE_VECTORS === '1') {
      const sealed = await sealXwing(bytes(vectors.recipient), transferInfoBytes(T, nN, nA, vkA), T, bytes(vectors.msg));
      const { signingKey } = await vectorSigner(vectors.vk_seed);
      const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', signingKey, labelledBytes('kyidentity/keyring-transfer/3/packet', T, nN, nA, vkA, sealed)));
      vectors.browser_transfer = { sender_key: 'xwing:1', sealed: encodeKeyringBytes(sealed), signature: encodeKeyringBytes(signature) };
      writeFileSync(vectorsURL, JSON.stringify(vectors, null, 2) + '\n');
    }
    const pending = { id: vectors.id, recipient_key: vectors.recipient, commit: vectors.commit, transcript: T, nN, nA, vkA, privateKey: bytes(vectors.seed) };
    for (const packet of [vectors.go_transfer, vectors.browser_transfer]) {
      expect(await openTransfer({ ...pending }, packet)).toEqual(bytes(vectors.msg));
    }
  });

  it('changing T, n_N, n_A or vk_A changes the SAS, and the packet no longer opens', async () => {
    const T = transferTranscript(context, vectors.id, vectors.recipient);
    const nN = bytes(vectors.n_n), nA = bytes(vectors.n_a), vkA = bytes(vectors.vk_a), vkY = bytes(vectors.relay.vk_y);
    const otherT = transferTranscript({ ...context, org_id: 'org-B' }, vectors.id, vectors.recipient);
    const pending = { id: vectors.id, recipient_key: vectors.recipient, commit: vectors.commit, transcript: T, nN, nA, vkA, privateKey: bytes(vectors.seed) };
    const honest = await transferSAS(T, nN, nA, vkA);
    for (const [t, n, a, k] of [[otherT, nN, nA, vkA], [T, nA, nA, vkA], [T, nN, nN, vkA], [T, nN, nA, vkY]] as const) {
      expect(await transferSAS(t, n, a, k)).not.toBe(honest);
      await expect(openTransfer({ ...pending, transcript: t, nN: n, nA: a, vkA: k }, vectors.go_transfer)).rejects.toBeInstanceOf(TransferTampered);
    }
  });

  it('refuses a packet whose signature is missing, malformed, from another key or over another packet', async () => {
    const T = transferTranscript(context, vectors.id, vectors.recipient);
    const pending = {
      id: vectors.id, recipient_key: vectors.recipient, commit: vectors.commit, transcript: T,
      nN: bytes(vectors.n_n), nA: bytes(vectors.n_a), vkA: bytes(vectors.vk_a), privateKey: bytes(vectors.seed),
    };
    const go = vectors.go_transfer, browser = vectors.browser_transfer;
    for (const packet of [
      { ...go, signature: '' },
      { sender_key: go.sender_key, sealed: go.sealed } as typeof go,
      { ...go, signature: encodeKeyringBytes(new Uint8Array(64)) },
      { ...go, signature: go.signature.slice(1) },
      { ...go, signature: browser.signature }, // a real signature, over a different packet
      { ...go, sealed: browser.sealed },
    ]) {
      await expect(openTransfer({ ...pending }, packet)).rejects.toBeInstanceOf(TransferTampered);
    }
    // The same packet opens with its own signature.
    expect(await openTransfer({ ...pending }, go)).toEqual(bytes(vectors.msg));
  });

  it('a relay collision is exactly the 1-in-10^6 case: matching numbers, and the SRK sealed to the relay', async () => {
    const relayT = transferTranscript(context, vectors.id, vectors.relay.recipient);
    const realT = transferTranscript(context, vectors.id, vectors.recipient);
    const nA = bytes(vectors.n_a), nX = bytes(vectors.relay.n_x), nY = bytes(vectors.relay.n_y);
    const vkA = bytes(vectors.vk_a);
    expect(await transferSAS(relayT, nX, nA, vkA)).toBe(vectors.relay.sas);
    expect(await transferSAS(realT, bytes(vectors.n_n), nY, bytes(vectors.relay.vk_y))).toBe(vectors.relay.sas);
    const relayCommit = await transferCommit(relayT, nX);
    const approval = pinListedTransfer(context, { id: vectors.id, recipient_key: vectors.relay.recipient, commit: relayCommit });
    approval.nA.set(nA);
    Object.assign(approval, await vectorSigner(vectors.vk_seed));
    await acceptReveal(approval, vectors.relay.n_x);
    expect(await approverSAS(approval)).toBe(vectors.relay.sas);
    const stolen = newKeyringSecret();
    const packet = await sealTransfer(approval, stolen);
    const relay = { id: vectors.id, recipient_key: vectors.relay.recipient, commit: relayCommit, transcript: relayT, nN: nX, nA, vkA, privateKey: bytes(vectors.relay.seed) };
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

  // A server can read every input to the HPKE info once n_N is revealed, and the recipient
  // key is public, so it can seal a root it knows. Only the approver's signature tells them apart.
  it.each([
    ['keeps the approver’s signature', (honest: Packet) => honest.signature],
    ['signs with its own key', async (_: Packet, forged: Uint8Array<ArrayBuffer>) => {
      const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign']) as CryptoKeyPair;
      return encodeKeyringBytes(new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, forged)));
    }],
  ])('a packet the server sealed itself under the pinned inputs is refused before the root is used (%s)', async (_name, sign) => {
    const server = honestServer();
    const known = newKeyringSecret();
    const onRoot = vi.fn();
    const run = await ceremonyRun({
      server,
      requester: api => ({
        ...api,
        claim: async id => {
          const r = server.rows.get(id)!;
          const T = transferTranscript(context, id, r.recipient_key);
          const nN = bytes(r.n_n!), nA = bytes(r.n_a!), vkA = bytes(r.vk_a!);
          const sealed = await sealXwing(bytes(r.recipient_key), transferInfoBytes(T, nN, nA, vkA), T, known);
          const forged = labelledBytes('kyidentity/keyring-transfer/3/packet', T, nN, nA, vkA, sealed);
          const honest = await api.claim(id);
          return { ...honest, sealed: encodeKeyringBytes(sealed), signature: await sign(honest, forged) };
        },
      }),
    });
    run.settled[0].status === 'fulfilled' && onRoot((run.settled[0] as PromiseFulfilledResult<Uint8Array>).value);
    expect(run.settled[0].status).toBe('rejected');
    expect(String((run.settled[0] as PromiseRejectedResult).reason)).toContain('ended unexpectedly');
    // No root reached the caller that registers the browser and provisions apps.
    expect(onRoot).not.toHaveBeenCalled();
    expect(run.requesterSASes).toEqual([run.approverShown]); // the numbers matched throughout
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
        nonce: async (id, value, cap) => { nA = value.n_a; return api.nonce(id, { ...value, n_a: nY }, cap); },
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
    ['loses the binding race (409)', async (server: ReturnType<typeof honestServer>, id: string) => { await server.approver.nonce(id, { n_a: 'first', vk_a: 'first' }, 'cap'); }],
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
      status: async () => ({ state: 'revealed', n_a: vectors.n_a, vk_a: vectors.vk_a }),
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
    expect([...server.rows.values()].map(r => [r.state, r.packet])).toEqual([['cancelled', undefined]]);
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

  it.each([
    ['a network failure while polling', { status: async () => { throw new TypeError('Failed to fetch'); } }],
    ['a server error on reveal', { reveal: async () => { throw new ApiError(503, {}); } }],
  ])('%s cancels the request, so the next one from this session is accepted', async (_name, failure) => {
    const server = honestServer();
    let live = 0; // the server's one-live-request-per-session rule
    const api: typeof requesterAPI = {
      ...server.requester,
      request: async body => {
        if (live) throw new ApiError(409, {});
        live += 1;
        return server.requester.request(body);
      },
      cancel: async id => { live -= 1; return server.requester.cancel(id); },
    };
    const approver = (async () => {
      await until(() => server.list().length === 1);
      await server.approver.nonce(server.list()[0].id, { n_a: vectors.n_a, vk_a: vectors.vk_a }, 'cap');
    })();
    const failing = runRequester(context, { signal: never, wait: tick, api: { ...api, ...failure }, onUpdate: () => undefined });
    await expect(failing).rejects.toBeDefined();
    await approver.catch(() => undefined);
    expect(live).toBe(0);
    const stop = new AbortController();
    const next = runRequester(context, { signal: stop.signal, wait: tick, api, onUpdate: () => undefined });
    next.catch(() => undefined);
    await until(() => live === 1);
    stop.abort();
    await expect(next).rejects.toBeDefined();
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
    const sent = await approverNonce(approval);
    await expect(approverSAS(approval)).resolves.toMatch(/^\d{6}$/);
    pinApproverNonce(pending, sent.n_a, sent.vk_a);
    expect(await requesterSAS(pending)).toBe(await approverSAS(approval));
    expect(() => pinApproverNonce(pending, encodeKeyringBytes(newKeyringSecret()), sent.vk_a)).toThrow(TransferTampered);
    expect(() => pinApproverNonce(pending, sent.n_a, encodeKeyringBytes(newKeyringSecret()))).toThrow(TransferTampered);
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
    serve({ state: 'nonce_set', n_a: good, vk_a: good });
    expect(await transferStatus(entry.id)).toEqual({ state: 'nonce_set', n_a: good, vk_a: good });
    serve(vectors.go_transfer);
    expect(await claimTransfer(entry.id)).toEqual(vectors.go_transfer);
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
    ['nonce status without vk_a', () => transferStatus(entry.id), { state: 'nonce_set', n_a: good }],
    ['status with a 31-byte vk_a', () => transferStatus(entry.id), { state: 'revealed', n_a: good, vk_a: encodeKeyringBytes(new Uint8Array(31)) }],
    ['status with a 31-byte nonce', () => transferStatus(entry.id), { state: 'revealed', n_a: encodeKeyringBytes(new Uint8Array(31)) }],
    ['status with a noncanonical nonce', () => transferStatus(entry.id), { state: 'revealed', n_a: good.slice(0, 42) + 'B' }],
    ['status with an unknown state', () => transferStatus(entry.id), { state: 'claimed' }],
    ['reveal with an extra field', () => readReveal(entry.id, 'cap'), { n_n: good, commit: good }],
    ['claim with an extra field', () => claimTransfer(entry.id), { ...vectors.go_transfer, n_a: good }],
    ['claim in another format', () => claimTransfer(entry.id), { ...vectors.go_transfer, sender_key: 'p256' }],
    ['claim without a signature', () => claimTransfer(entry.id), { sender_key: 'xwing:1', sealed: vectors.go_transfer.sealed }],
    ['claim with a short signature', () => claimTransfer(entry.id), { ...vectors.go_transfer, signature: encodeKeyringBytes(new Uint8Array(63)) }],
  ])('refuses %s', async (_name, call, body) => {
    serve(body);
    await expect(call()).rejects.toThrow();
  });
});

describe('KYT3 order and key lifetime', () => {
  afterEach(() => { vi.clearAllMocks(); });
  const vectorPending = () => ({
    id: vectors.id, recipient_key: vectors.recipient, commit: vectors.commit,
    transcript: transferTranscript(context, vectors.id, vectors.recipient),
    nN: bytes(vectors.n_n), nA: bytes(vectors.n_a), vkA: bytes(vectors.vk_a), privateKey: bytes(vectors.seed),
  });

  it('verifies the signature before decrypting: a bad signature never reaches the decryption', async () => {
    const open = vi.mocked(openXwing);
    open.mockClear();
    for (const signature of ['', encodeKeyringBytes(new Uint8Array(64)), vectors.browser_transfer.signature]) {
      await expect(openTransfer(vectorPending(), { ...vectors.go_transfer, signature })).rejects.toBeInstanceOf(TransferTampered);
    }
    expect(open).not.toHaveBeenCalled();
    // Positive control: the same packet with its own signature is decrypted, once.
    expect(await openTransfer(vectorPending(), vectors.go_transfer)).toEqual(bytes(vectors.msg));
    expect(open).toHaveBeenCalledTimes(1);
  });

  const zero = (b: Uint8Array | undefined) => b !== undefined && b.length > 0 && b.every(v => v === 0);
  const live = (b: Uint8Array | undefined) => b !== undefined && b.some(v => v !== 0);

  // Copies taken while the run is live show the buffers held secrets before they were wiped.
  async function track<T>(run: () => Promise<T>) {
    const requests = vi.mocked(newTransferRequest);
    const listed = vi.mocked(pinListedTransfer);
    requests.mockClear();
    listed.mockClear();
    const result = await run();
    const pending = await requests.mock.results[0]?.value as Awaited<ReturnType<typeof newTransferRequest>> | undefined;
    const approval = listed.mock.results[0]?.value as ApproverTransfer | undefined;
    return { result, pending, approval };
  }

  it('wipes both browsers’ secrets after a completed approval, and the approver drops its signing key', async () => {
    const approverAt: Record<string, boolean> = {};
    const requesterAt: Record<string, boolean> = {};
    const approvalNow = () => vi.mocked(pinListedTransfer).mock.results[0].value as ApproverTransfer;
    const { result, pending, approval } = await track(() => ceremonyRun({
      approver: api => ({
        ...api,
        nonce: async (id, body, cap) => {
          const a = approvalNow();
          Object.assign(approverAt, { nA: live(a.nA), vkA: live(a.vkA), signer: a.signingKey !== undefined });
          return api.nonce(id, body, cap);
        },
      }),
      requester: api => ({
        ...api,
        claim: async id => {
          const r = await (vi.mocked(newTransferRequest).mock.results[0].value as Promise<Awaited<ReturnType<typeof newTransferRequest>>>);
          const a = approvalNow();
          // The new browser still holds its secrets; the approver wiped its own on approving.
          Object.assign(requesterAt, { nN: live(r.nN), key: live(r.privateKey), approverWiped: zero(a.nA) && zero(a.vkA) && !a.signingKey });
          return api.claim(id);
        },
      }),
    }));
    expect(result.settled.map(s => s.status)).toEqual(['fulfilled', 'fulfilled']);
    expect(approverAt).toEqual({ nA: true, vkA: true, signer: true });
    expect(requesterAt).toEqual({ nN: true, key: true, approverWiped: true });
    expect([pending!.nN, pending!.privateKey, pending!.nA, pending!.vkA].every(zero)).toBe(true);
    expect([approval!.nA, approval!.nN, approval!.vkA].every(zero)).toBe(true);
    expect(approval!.signingKey).toBeUndefined();
  });

  it('wipes the new browser’s secrets when its wait is cancelled', async () => {
    const controller = new AbortController();
    const api: typeof requesterAPI = {
      request: async () => 0, status: async () => ({ state: 'pending' }), reveal: vi.fn(), claim: vi.fn(), cancel: vi.fn(async () => null),
    };
    const { result: settled, pending } = await track(async () => {
      const running = runRequester(context, { signal: controller.signal, wait: tick, api, onUpdate: () => undefined });
      await tick();
      const p = await (vi.mocked(newTransferRequest).mock.results[0].value as Promise<Awaited<ReturnType<typeof newTransferRequest>>>);
      expect([p.nN, p.privateKey].every(live)).toBe(true);
      controller.abort();
      return Promise.allSettled([running]);
    });
    expect(settled[0].status).toBe('rejected');
    expect([pending!.nN, pending!.privateKey].every(zero)).toBe(true);
  });

  it('wipes both browsers’ secrets when the ceremony fails', async () => {
    // The new browser: a claim that fails after approval.
    const claimFails = await track(() => ceremonyRun({
      requester: api => ({ ...api, claim: async () => { throw new TypeError('Failed to fetch'); } }),
    }));
    expect(claimFails.result.settled[0].status).toBe('rejected');
    expect([claimFails.pending!.nN, claimFails.pending!.privateKey, claimFails.pending!.nA, claimFails.pending!.vkA].every(zero)).toBe(true);
    // The approver: a revealed n_N that fails the commitment, so nothing is sealed.
    const tampered = await track(() => ceremonyRun({
      approver: api => ({ ...api, reveal: async (id, cap) => { await api.reveal(id, cap); return vectors.n_n; } }),
    }));
    expect(tampered.result.settled[1].status).toBe('rejected');
    expect(tampered.result.seals).toHaveLength(0);
    expect([tampered.approval!.nA, tampered.approval!.vkA].every(zero)).toBe(true);
    expect(tampered.approval!.signingKey).toBeUndefined();
  });
});
