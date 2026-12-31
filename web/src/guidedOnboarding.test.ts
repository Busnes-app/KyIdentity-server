import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { countryList } from './components/GuidedOnboarding';
import { checkGuidedSetup, guided, onMailRefused, onSetupOver, sealCheckedRecovery, setupOver, signupURL } from './guidedAPI';
import { formatRecoveryKey, importKeyringSecret, newKeyringSecret, parseRecoveryKey, unwrapRoot } from './keyringCrypto';

const strip = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8').replace(/^\s*\/\/.*$/gm, '');
const page = strip('./components/GuidedOnboarding.tsx');
const client = strip('./guidedAPI.ts');

const status = {
  state: 'setting_up', csrfToken: 'c1', sms: true, issuer: 'https://id.example.test',
  steps: { address: 'ada@mail.example.test', recovery: false, factor: false, deadline: 1, user_id: 'u1', org_id: 'o1' },
};

// OPAQUE: no server ever receives a password. The page sends nothing itself, and the guided
// client has no password field; the password step is the OPAQUE form under the grant.
describe('GuidedOnboarding', () => {
  it('has no password input, and only the guided client sends', () => {
    expect(page).not.toMatch(/type=["']password["']/);
    expect(page).not.toMatch(/method:|body:|fetch\(/);
    expect(page).not.toMatch(/\bpassword\s*[:,}]/i);
    expect(client).not.toMatch(/pass(word|phrase)/i);
  });

  it('sets the password through OPAQUE registration under the grant', () => {
    expect(page).toContain('<AccountLinkView kind="onboarding_grant" token={grant}');
    const form = readFileSync(new URL('./components/AccountLinkView.tsx', import.meta.url), 'utf8');
    expect(form).toContain('opaqueRegister(password');
    expect(form).not.toMatch(/JSON\.stringify\(\{[^}]*\bpassword\b/);
  });
});

describe('guided setup status', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('can retry after service, network, and malformed-response failures', async () => {
    const request = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({}, { status: 503 }))
      .mockRejectedValueOnce(new TypeError('Network error'))
      .mockResolvedValueOnce(Response.json({ state: 'unknown' }))
      .mockResolvedValueOnce(Response.json(status));
    vi.stubGlobal('fetch', request);

    for (let i = 0; i < 3; i++) expect(await checkGuidedSetup()).toBe('unavailable');
    expect(await checkGuidedSetup()).toEqual({ address: 'ada@mail.example.test', recovery: false, factor: false, sms: true, voice: false, countries: [],
      ring: { issuer: 'https://id.example.test', org_id: 'o1', user_id: 'u1' } });
    expect(request).toHaveBeenCalledTimes(4);
    for (const [url, options] of request.mock.calls) {
      expect(url).toBe('/api/onboarding/status');
      expect(options?.credentials).toBe('same-origin');
      expect(options?.method).toBe('GET');
      expect(options?.body).toBeUndefined();
    }
  });

  it('shows expiry only when the server explicitly rejects the setup credential', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({}, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ error: 'invalid_setup' }, { status: 401 })));

    expect(await checkGuidedSetup()).toBe('unavailable');
    expect(await checkGuidedSetup()).toBe('expired');
  });

  it("knows whether the setup's time is over, by the server's clock", async () => {
    const at = Date.parse('2026-12-29T12:00:00Z');
    vi.useFakeTimers({ now: at + 3 * 3600_000 }); // this browser is three hours ahead
    try {
      vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValue(Response.json({ ...status, steps: { ...status.steps, deadline: at / 1000 + 3600 } }, { headers: { Date: new Date(at).toUTCString() } })));
      await checkGuidedSetup();
      expect(setupOver()).toBe(false);
      vi.advanceTimersByTime(59 * 60_000);
      expect(setupOver()).toBe(false);
      // A page left open changes by itself, once; one that is gone hears nothing.
      const done = vi.fn(), gone = vi.fn();
      onSetupOver(done);
      onSetupOver(gone)();
      vi.advanceTimersByTime(59_000);
      expect(done).not.toHaveBeenCalled();
      vi.advanceTimersByTime(60_000);
      expect(setupOver()).toBe(true);
      expect(done).toHaveBeenCalledTimes(1);
      expect(gone).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('links only to an https signup page', async () => {
    const answer = (body: object, status = 200) => Response.json(body, { status });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>()
      .mockResolvedValueOnce(answer({ hosted: true, signup: 'https://signup.example.test/trial' }))
      .mockResolvedValueOnce(answer({ hosted: true }))
      .mockResolvedValueOnce(answer({ hosted: true, signup: 'javascript:alert(1)' }))
      .mockResolvedValueOnce(answer({}, 503)));
    expect(await signupURL()).toBe('https://signup.example.test/trial');
    for (let i = 0; i < 3; i++) expect(await signupURL()).toBeUndefined();
  });
});

describe('guided steps', () => {
  it('reads which factor a returning holder has to confirm', async () => {
    const answer = (factor: string) => Response.json({ state: 'confirm_factor', csrfToken: 'c', factor, address: 'ada@mail.example.test' });
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValueOnce(answer('passkey')).mockResolvedValueOnce(answer('kyauth')).mockResolvedValueOnce(answer('other')));
    expect(await checkGuidedSetup()).toEqual({ confirm: 'passkey' });
    expect(await checkGuidedSetup()).toEqual({ confirm: 'kyauth' });
    expect(await checkGuidedSetup()).toBe('unavailable');
  });

  it('keeps asking while the mail waits, and stops when nobody can tell', async () => {
    vi.useFakeTimers();
    try {
      const answer = (result: string) => Response.json({ result });
      const request = vi.fn<typeof fetch>().mockResolvedValueOnce(answer('waiting')).mockResolvedValueOnce(answer('')).mockResolvedValueOnce(answer('unknown'));
      vi.stubGlobal('fetch', request);
      const refused = vi.fn();
      const unsent = vi.fn();
      onMailRefused(refused, unsent);
      await vi.advanceTimersByTimeAsync(120_000);
      expect(unsent.mock.calls).toEqual([['waiting'], [''], ['unknown']]);
      expect(request).toHaveBeenCalledTimes(3);
      expect(refused).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });

  it('tells once when the mail with the code was refused, and stops asking', async () => {
    vi.useFakeTimers();
    try {
      const answer = (result: string) => Response.json({ result });
      const request = vi.fn<typeof fetch>().mockResolvedValueOnce(answer('')).mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce(answer('undelivered'));
      vi.stubGlobal('fetch', request);
      const refused = vi.fn();
      onMailRefused(refused);
      await vi.advanceTimersByTimeAsync(20_000);
      expect(refused).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(60_000);
      expect(refused.mock.calls).toEqual([[false]]);
      expect(request).toHaveBeenCalledTimes(3);
      expect(request.mock.calls[0][0]).toBe('/api/onboarding/recovery/mail');

      // One that arrived ends it quietly, and so does leaving the page, also during a request.
      request.mockResolvedValueOnce(answer('delivered'));
      onMailRefused(refused);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(request).toHaveBeenCalledTimes(4);
      let reply = (_: Response) => {};
      request.mockReturnValueOnce(new Promise((r) => { reply = r; }));
      const stop = onMailRefused(refused);
      await vi.advanceTimersByTimeAsync(10_000);
      stop();
      reply(answer('undelivered'));
      await vi.advanceTimersByTimeAsync(60_000);
      expect(refused).toHaveBeenCalledTimes(1);

      // Sent again another way: the page says so, once.
      request.mockResolvedValueOnce(answer('sent_again'));
      onMailRefused(refused);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(refused.mock.calls).toEqual([[false], [true]]);

      // Without a result it ends after 15 minutes.
      request.mockClear();
      request.mockImplementation(async () => answer(''));
      onMailRefused(refused);
      await vi.advanceTimersByTimeAsync(3600_000);
      expect(request).toHaveBeenCalledTimes(90);
    } finally {
      vi.useRealTimers();
    }
  });

  it('binds Voice fallback to the same recovery number and exposes the privacy cost', async () => {
    const request = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ completed: false, call: true }))
      .mockResolvedValueOnce(Response.json({ completed: false, call: false })).mockResolvedValueOnce(Response.json({ completed: false }));
    vi.stubGlobal('fetch', request);
    expect(await guided.sendCode('sms', '+33612345678', 'call')).toBe(true);
    expect(await guided.sendCode('sms', '+299221234')).toBe(false);
    expect(await guided.sendCode('email', 'ada@elsewhere.example')).toBe(false);
    expect(page).toContain('{callable && ');
    expect(JSON.parse(String(request.mock.calls[0][1]?.body))).toEqual({ kind: 'sms', contact: '+33612345678', delivery: 'call' });
    expect(page).toContain('Call this number instead');
    expect(page).toContain('US1 region, including EU numbers');
    expect(page).toContain('not by text message');
  });
  afterEach(() => vi.unstubAllGlobals());

  it('names the countries the server lists', () => {
    expect(countryList(['DE', 'GB', 'AT'])).toBe('Austria, Germany, or United Kingdom');
    expect(countryList(['US'])).toBe('United States');
  });

  it('sends each step with the token the previous answer rotated in, and no user handle', async () => {
    const request = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json(status))
      .mockResolvedValueOnce(Response.json({ completed: false, csrfToken: 'c2' }))
      .mockResolvedValueOnce(Response.json({ completed: true }));
    vi.stubGlobal('fetch', request);

    await checkGuidedSetup();
    expect(await guided.verifyCode('123456')).toBe(false);
    expect(await guided.assertFinish({ credentialId: 'a', authenticatorData: 'b', clientDataJSON: 'c', signature: 'd', userHandle: 'u1' })).toBe(true);
    const [, verify, assert] = request.mock.calls;
    expect(new Headers(verify[1]?.headers).get('X-CSRF-Token')).toBe('c1');
    expect(new Headers(assert[1]?.headers).get('X-CSRF-Token')).toBe('c2');
    expect(JSON.parse(String(assert[1]?.body))).toEqual({ credentialId: 'a', authenticatorData: 'b', clientDataJSON: 'c', signature: 'd' });
  });
});

describe('Emergency Kit check', () => {
  const context = { issuer: 'https://id.example.test', org_id: 'o1', user_id: 'u1', keyring_version: '26142ca4-a93c-4dc3-b314-dad35b7fb82f' };
  const kit = formatRecoveryKey(newKeyringSecret());

  it('refuses a key that is not the kit', async () => {
    const other = formatRecoveryKey(newKeyringSecret());
    await expect(sealCheckedRecovery(context, kit, other, newKeyringSecret())).rejects.toThrow(/does not match/);
    await expect(sealCheckedRecovery(context, kit, 'KYR1-nope', newKeyringSecret())).rejects.toThrow();
  });

  it('seals the root so the kit opens it', async () => {
    const root = newKeyringSecret();
    const w = await sealCheckedRecovery(context, kit, kit.toLowerCase(), root);
    const opened = await unwrapRoot({ context, id: w.id, kind: 'recovery' }, await importKeyringSecret(parseRecoveryKey(kit)), w.sealed);
    expect(opened).toEqual(root);
  });
});
