import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { checkGuidedSetup } from './components/GuidedOnboarding';

const source = readFileSync(new URL('./components/GuidedOnboarding.tsx', import.meta.url), 'utf8')
  .replace(/^\s*\/\/.*$/gm, '');

// OPAQUE: no server ever receives a password. Until the OPAQUE client lands, the guided
// page must not collect or send one.
describe('GuidedOnboarding', () => {
  it('has no password input and sends nothing', () => {
    expect(source).not.toMatch(/type=["']password["']/);
    expect(source).not.toMatch(/method:|body:|fetch\(/);
    expect(source).not.toMatch(/\bpassword\s*[:,}]/i);
  });

  it('shows the password step as a placeholder', () => {
    expect(source).toContain('Set your password');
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
