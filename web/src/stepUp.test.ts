import { afterEach, describe, expect, it, vi } from 'vitest';

// OPAQUE runs in a Worker, which tests replace: the protocol has its own interop test.
vi.mock('./opaque', () => ({
  parseKSF: (v: unknown) => v,
  opaqueLogin: async (_password: string, start: (ke1: string) => Promise<unknown>) => { await start('KE1'); return 'KE3'; },
}));
import { fetchCSRF, setStaffOrg } from './api';
import { parseStepUpMethods, parseStepUpReply, verifyStepUp } from './stepUp';

afterEach(() => { setStaffOrg(''); vi.unstubAllGlobals(); vi.useRealTimers(); });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(r => { resolve = r; });
  return { promise, resolve };
}
function response(body: unknown) {
  return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
}
const credentials = { password: '', code: '', method: 'push' as const, operation: 'POST /api/admin/users' };
const challenge = {
  kind: 'challenge', method: 'push', challengeToken: 'opaque',
  expiresAt: new Date(Date.now() + 300_000).toISOString(), matchDigits: '42',
};
async function prepareFetch(reply: Promise<Response>) {
  const fetch = vi.fn()
    .mockResolvedValueOnce(response({ csrfToken: 'csrf' }))
    .mockImplementationOnce(() => reply)
    .mockResolvedValue(response({ success: true }));
  vi.stubGlobal('fetch', fetch);
  await fetchCSRF(true);
  return fetch;
}
describe('step-up cancellation', () => {
  it.each(['grant', 'challenge'])('revokes a late %s without delivering it', async kind => {
    const late = deferred<Response>();
    const fetch = await prepareFetch(late.promise);
    const controller = new AbortController();
    const result = verifyStepUp(credentials, controller.signal, vi.fn());
    const rejected = expect(result).rejects.toThrow('cancelled');
    controller.abort();
    late.resolve(response(kind === 'grant'
      ? { kind, stepUpToken: 'opaque', expiresAt: challenge.expiresAt } : challenge));
    await rejected;
    expect(fetch.mock.calls.at(-1)?.[0]).toBe('/api/auth/step-up/cancel');
    expect(JSON.parse(fetch.mock.calls.at(-1)?.[1].body)).toEqual({ challengeToken: 'opaque' });
  });
  it('revokes a completion that races dismissal', async () => {
    const finish = deferred<Response>();
    const fetch = await prepareFetch(Promise.resolve(response(challenge)));
    fetch.mockImplementationOnce(() => finish.promise);
    const controller = new AbortController();
    const showPush = vi.fn();
    const result = verifyStepUp(credentials, controller.signal, showPush);
    const rejected = expect(result).rejects.toThrow('cancelled');
    await vi.waitFor(() => expect(showPush).toHaveBeenCalledWith('42'));
    controller.abort();
    finish.resolve(response({ kind: 'grant', stepUpToken: 'opaque', expiresAt: challenge.expiresAt }));
    await rejected;
    expect(fetch.mock.calls.at(-1)?.[0]).toBe('/api/auth/step-up/cancel');
  });
  it('delivers a live approved push once', async () => {
    const fetch = await prepareFetch(Promise.resolve(response(challenge)));
    fetch.mockResolvedValueOnce(response({ kind: 'grant', stepUpToken: 'opaque', expiresAt: challenge.expiresAt }));
    await expect(verifyStepUp(credentials, new AbortController().signal, vi.fn())).resolves.toBe('opaque');
    expect(fetch.mock.calls.map(call => call[0])).toEqual([
      '/api/auth/csrf', '/api/auth/step-up', '/api/auth/step-up/finish',
    ]);
  });
});
describe('step-up response boundary', () => {
  it('rejects unknown methods and incomplete challenges', () => {
    expect(() => parseStepUpMethods({ methods: ['password'] })).toThrow();
    expect(() => parseStepUpReply({ ...challenge, expiresAt: 'yesterday' })).toThrow();
    expect(() => parseStepUpReply({ ...challenge, matchDigits: 42 })).toThrow();
    expect(() => parseStepUpReply({ ...challenge, method: 'webauthn' })).toThrow();
    expect(parseStepUpMethods({ methods: ['totp', 'push', 'webauthn', 'recovery'] })).toHaveLength(4);
  });
});

describe('password step-up', () => {
  it('sends an OPAQUE proof bound to the operation, never the password', async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(response({ csrfToken: 'csrf' }))
      .mockResolvedValueOnce(response({ handle: 'h1', ke2: 'KE2', ksf: { memoryKiB: 8, time: 1, threads: 1 } }))
      .mockResolvedValueOnce(response({ kind: 'grant', stepUpToken: 'grant', expiresAt: challenge.expiresAt }));
    vi.stubGlobal('fetch', fetch);
    await fetchCSRF(true);
    const grant = await verifyStepUp({ ...credentials, password: 'secret-pass-123', method: '' }, new AbortController().signal, vi.fn());
    expect(grant).toBe('grant');
    expect(fetch.mock.calls[1][0]).toBe('/api/auth/step-up/start');
    expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({ ke1: 'KE1', operation: 'POST /api/admin/users' });
    expect(JSON.parse(fetch.mock.calls[2][1].body)).toMatchObject({ handle: 'h1', ke3: 'KE3', operation: 'POST /api/admin/users' });
    expect(fetch.mock.calls.some(([, init]) => String(init?.body ?? '').includes('secret-pass-123'))).toBe(false);
  });

  it('sends X-Ky-Org on admin step-up requests and omits it on user operations', async () => {
    setStaffOrg('org-a');
    const fetch = vi.fn()
      .mockResolvedValueOnce(response({ csrfToken: 'csrf' }))
      .mockResolvedValueOnce(response({ handle: 'h1', ke2: 'KE2', ksf: { memoryKiB: 8, time: 1, threads: 1 } }))
      .mockResolvedValueOnce(response({ kind: 'grant', stepUpToken: 'g-admin', expiresAt: challenge.expiresAt }))
      .mockResolvedValueOnce(response({ handle: 'h2', ke2: 'KE2', ksf: { memoryKiB: 8, time: 1, threads: 1 } }))
      .mockResolvedValueOnce(response({ kind: 'grant', stepUpToken: 'g-user', expiresAt: challenge.expiresAt }));
    vi.stubGlobal('fetch', fetch);
    await fetchCSRF(true);
    await verifyStepUp({ password: 'p', code: '', method: '', operation: 'POST /api/admin/groups' }, new AbortController().signal, vi.fn());
    await verifyStepUp({ password: 'p', code: '', method: '', operation: 'POST /api/user/password' }, new AbortController().signal, vi.fn());
    expect(new Headers(fetch.mock.calls[1][1].headers).get('X-Ky-Org')).toBe('org-a');
    expect(new Headers(fetch.mock.calls[2][1].headers).get('X-Ky-Org')).toBe('org-a');
    expect(new Headers(fetch.mock.calls[3][1].headers).get('X-Ky-Org')).toBeNull();
    expect(new Headers(fetch.mock.calls[4][1].headers).get('X-Ky-Org')).toBeNull();
  });
});
