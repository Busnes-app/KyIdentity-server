import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { checkGuidedSetup } from './components/GuidedOnboarding';

const source = readFileSync(new URL('./components/GuidedOnboarding.tsx', import.meta.url), 'utf8')
  .replace(/^\s*\/\/.*$/gm, '');

// OPAQUE: no server ever receives a password. The guided page itself collects and sends
// nothing; its password step is the OPAQUE registration form under the onboarding grant.
describe('GuidedOnboarding', () => {
  it('has no password input and sends nothing', () => {
    expect(source).not.toMatch(/type=["']password["']/);
    expect(source).not.toMatch(/method:|body:|fetch\(/);
    expect(source).not.toMatch(/\bpassword\s*[:,}]/i);
  });

  it('sets the password through OPAQUE registration under the grant', () => {
    expect(source).toContain('<AccountLinkView kind="onboarding_grant" token={grant}');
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
      .mockResolvedValueOnce(Response.json({ state: 'setting_up' }));
    vi.stubGlobal('fetch', request);

    for (let i = 0; i < 3; i++) expect(await checkGuidedSetup()).toBe('unavailable');
    expect(await checkGuidedSetup()).toBe('setting_up');
    expect(request).toHaveBeenCalledTimes(4);
    for (const [url, options] of request.mock.calls) {
      expect(url).toBe('/api/onboarding/status');
      expect(options?.credentials).toBe('same-origin');
      expect(options?.method ?? 'GET').toBe('GET');
      expect(options?.body).toBeUndefined();
    }
  });

  it('shows expiry only when the server explicitly rejects the setup credential', async () => {
    vi.stubGlobal('window', new EventTarget());
    vi.stubGlobal('fetch', vi.fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({}, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ error: 'invalid_setup' }, { status: 401 })));

    expect(await checkGuidedSetup()).toBe('unavailable');
    expect(await checkGuidedSetup()).toBe('expired');
  });
});
