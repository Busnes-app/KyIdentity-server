import 'fake-indexeddb/auto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ceremonyLock, ceremonyStatus, CeremonyLimit, clearCeremonyWarning, dismissTransfers, finishCeremony, lockHeld,
  noteForDialog, releaseCeremony, reserveCeremony,
} from './keyringCeremony';
import { fakeLocks } from './fakeLocks';
import { runApprover } from './keyringTransfer';
import type { ListedTransfer } from './keyringAPI';
import { encodeKeyringBytes } from './keyringCrypto';
import { ApiError } from './api';

const minute = 60_000;
let clock = 1_800_000_000_000;
const scope = () => 'scope-' + crypto.randomUUID();
const ids = (n: number) => Array.from({ length: n }, () => crypto.randomUUID());
const listed = (id: string, expiresAt = clock / 1000 + 300): ListedTransfer =>
  ({ id, recipient_key: '', commit: '', signed_in_at: 1, expires_at: expiresAt });
const nobody = async () => false;

describe('ceremony accounting', () => {
  beforeEach(() => { vi.spyOn(Date, 'now').mockImplementation(() => clock); });
  afterEach(() => { vi.restoreAllMocks(); });

  it('allows three ceremonies in ten minutes, then refuses for ten minutes from the third', async () => {
    const s = scope();
    for (const id of ids(3)) {
      await reserveCeremony(s, id, clock + 5 * minute);
      clock += minute;
    }
    const third = clock - minute;
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toMatchObject({ retryAt: third + 10 * minute });
    expect((await ceremonyStatus(s, async () => true)).cooldownUntil).toBe(third + 10 * minute);
    clock = third + 10 * minute - 1;
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toBeInstanceOf(CeremonyLimit);
    clock = third + 10 * minute;
    await reserveCeremony(s, crypto.randomUUID(), clock);
  });

  it('two tabs racing past the limit: exactly one reservation wins', async () => {
    for (let round = 0; round < 5; round += 1) {
      const s = scope();
      for (const id of ids(2)) await reserveCeremony(s, id, clock);
      const results = await Promise.allSettled(ids(2).map(id => reserveCeremony(s, id, clock)));
      expect(results.map(r => r.status).sort()).toEqual(['fulfilled', 'rejected']);
    }
  });

  it('a reload mid-ceremony keeps the count and shows the warning; a running one does not', async () => {
    const locks = fakeLocks();
    const s = scope();
    const [running, orphaned] = ids(2);
    await reserveCeremony(s, running, clock + 5 * minute);
    await reserveCeremony(s, orphaned, clock + 5 * minute);
    let release = () => {};
    const holding = locks.request(ceremonyLock(s, running), () => new Promise<void>(r => { release = r; }));
    await Promise.resolve();
    // The reloaded tab probes both locks: only the orphan is free.
    const probe = (id: string) => lockHeld(locks as unknown as LockManager, ceremonyLock(s, id));
    expect(await ceremonyStatus(s, probe)).toEqual({ warning: true, cooldownUntil: 0 });
    await clearCeremonyWarning(s);
    expect((await ceremonyStatus(s, probe)).warning).toBe(false); // the running one is still running
    release();
    await holding;
    await finishCeremony(s, running, false);
    expect((await ceremonyStatus(s, nobody)).warning).toBe(false);
    await reserveCeremony(s, crypto.randomUUID(), clock);
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toBeInstanceOf(CeremonyLimit);
  });

  it('an ambiguous nonce PUT still counts, and warns', async () => {
    const s = scope();
    const entry = listed(crypto.randomUUID());
    entry.recipient_key = encodeKeyringBytes(new Uint8Array(1216));
    entry.commit = encodeKeyringBytes(new Uint8Array(32));
    const seal = vi.fn();
    await expect(runApprover({ issuer: 'i', org_id: 'o', user_id: 'u', keyring_version: 'v' }, entry, {
      capability: 'cap', signal: new AbortController().signal, decide: vi.fn(), seal,
      ceremony: { reserve: (id, at) => reserveCeremony(s, id, at), finish: (id, warn) => finishCeremony(s, id, warn), release: id => releaseCeremony(s, id) },
      api: { nonce: async () => { throw new TypeError('Failed to fetch'); }, reveal: vi.fn(), deny: vi.fn() },
    })).rejects.toThrow('Failed to fetch');
    expect(seal).not.toHaveBeenCalled();
    expect((await ceremonyStatus(s, nobody)).warning).toBe(true);
    for (const id of ids(2)) await reserveCeremony(s, id, clock);
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toBeInstanceOf(CeremonyLimit);
  });

  it.each([409, 404])('a nonce PUT refused with %i neither counts nor warns', async status => {
    const s = scope();
    for (const id of ids(2)) {
      await reserveCeremony(s, id, clock);
      await finishCeremony(s, id, false);
    }
    const entry = listed(crypto.randomUUID());
    entry.recipient_key = encodeKeyringBytes(new Uint8Array(1216));
    entry.commit = encodeKeyringBytes(new Uint8Array(32));
    const deny = vi.fn();
    const outcome = await runApprover({ issuer: 'i', org_id: 'o', user_id: 'u', keyring_version: 'v' }, entry, {
      capability: 'cap', signal: new AbortController().signal, decide: vi.fn(), seal: vi.fn(),
      ceremony: { reserve: (id, at) => reserveCeremony(s, id, at), finish: (id, warn) => finishCeremony(s, id, warn), release: id => releaseCeremony(s, id) },
      api: { nonce: async () => { throw new ApiError(status, {}); }, reveal: vi.fn(), deny },
    });
    expect(outcome).toBe('elsewhere');
    expect(deny).not.toHaveBeenCalled();
    // The released start lifts the cooldown it began: the third slot is free again.
    expect(await ceremonyStatus(s, nobody)).toEqual({ warning: false, cooldownUntil: 0 });
    await reserveCeremony(s, crypto.randomUUID(), clock);
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toBeInstanceOf(CeremonyLimit);
  });

  it('a clock moved backwards never shortens the cooldown', async () => {
    const s = scope();
    for (const id of ids(3)) await reserveCeremony(s, id, clock);
    const until = clock + 10 * minute;
    clock -= 60 * minute;
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toMatchObject({ retryAt: until });
    clock += 60 * minute + 9 * minute;
    await expect(reserveCeremony(s, crypto.randomUUID(), clock)).rejects.toBeInstanceOf(CeremonyLimit);
    clock += minute;
    await reserveCeremony(s, crypto.randomUUID(), clock);
  });

  it('the warning persists until dismissed', async () => {
    const s = scope();
    const [id] = ids(1);
    await reserveCeremony(s, id, clock);
    await finishCeremony(s, id, true);
    expect((await ceremonyStatus(s, nobody)).warning).toBe(true);
    expect((await ceremonyStatus(s, nobody)).warning).toBe(true);
    await clearCeremonyWarning(s);
    expect((await ceremonyStatus(s, nobody)).warning).toBe(false);
  });
});

describe('approval popup pacing', () => {
  beforeEach(() => { vi.spyOn(Date, 'now').mockImplementation(() => clock); });
  afterEach(() => { vi.restoreAllMocks(); });

  it('opens at most one dialog per ten minutes; later requests only badge', async () => {
    const s = scope();
    const first = listed(crypto.randomUUID());
    expect(await noteForDialog(s, [first])).toEqual([first.id]);
    // Cancelling and recreating makes new IDs, which still wait out the ten minutes.
    for (let i = 0; i < 5; i += 1) {
      clock += minute;
      expect(await noteForDialog(s, [listed(crypto.randomUUID())])).toEqual([]);
    }
    clock += 5 * minute;
    const later = listed(crypto.randomUUID());
    expect(await noteForDialog(s, [later])).toEqual([later.id]);
  });

  it('dismissals persist across tabs and reloads until the request expires', async () => {
    const s = scope();
    // A long expiry here only so the ten-minute dialog gap can pass inside it.
    const entry = listed(crypto.randomUUID(), clock / 1000 + 20 * 60);
    await dismissTransfers(s, [entry]);
    clock += 11 * minute;
    expect(await noteForDialog(s, [entry])).toEqual([]);
    const other = listed(crypto.randomUUID(), clock / 1000 + 300);
    expect(await noteForDialog(s, [entry, other])).toEqual([other.id]);
    // Past its expiry the dismissal is dropped: a server still listing it is no longer ignored.
    clock += 11 * minute;
    expect(await noteForDialog(s, [entry])).toEqual([entry.id]);
  });

  it('showing or dismissing the dialog never counts as a ceremony', async () => {
    const s = scope();
    for (let i = 0; i < 5; i += 1) {
      const entry = listed(crypto.randomUUID());
      await noteForDialog(s, [entry]);
      await dismissTransfers(s, [entry]);
      clock += 11 * minute;
    }
    for (const id of ids(3)) await reserveCeremony(s, id, clock);
  });
});
