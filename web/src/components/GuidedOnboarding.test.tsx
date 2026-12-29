import { readFileSync } from 'node:fs';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';
import { copyPairingValue, ExpiredView, isInvalidSetup, MatchDigits, PairingView } from './GuidedOnboarding';

const css = readFileSync(new URL('../index.css', import.meta.url), 'utf8');
const source = readFileSync(new URL('./GuidedOnboarding.tsx', import.meta.url), 'utf8');

const base = {
  pin: '570061',
  userId: 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d',
  serverUrl: 'https://id.example.test',
  drawQR: () => {},
  busy: false,
  onApprove: () => {},
  onBack: () => {},
};

describe('GuidedOnboarding pairing view', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders PIN and User ID with copy controls on hosted builds and hides Server URL', () => {
    const html = renderToStaticMarkup(<PairingView {...base} hosted />);
    expect(html).toContain('enter the PIN and User ID below');
    expect(html).not.toContain('Server URL');
    expect(html).not.toContain(base.serverUrl);
    expect(html).toContain('<dt>PIN</dt>');
    expect(html).toContain(`>${base.pin}</code>`);
    expect(html).toContain('aria-label="Copy PIN"');
    expect(html).toContain('<dt>User ID</dt>');
    expect(html).toContain(`>${base.userId}</code>`);
    expect(html).toContain('aria-label="Copy User ID"');
  });

  it('renders Server URL, PIN and User ID on self-hosted builds', () => {
    const html = renderToStaticMarkup(<PairingView {...base} hosted={false} />);
    expect(html).toContain('enter the Server URL, PIN and User ID below');
    expect(html).toContain('<dt>Server URL</dt>');
    expect(html).toContain(`>${base.serverUrl}</code>`);
    expect(html).toContain('aria-label="Copy Server URL"');
    expect(html).toContain('<dt>PIN</dt>');
    expect(html).toContain(`>${base.pin}</code>`);
    expect(html).toContain('<dt>User ID</dt>');
    expect(html).toContain(`>${base.userId}</code>`);
  });

  it('centres the QR canvas in a quiet-zone container using ky-ui tokens only', () => {
    const html = renderToStaticMarkup(<PairingView {...base} hosted />);
    expect(html).toMatch(/<div class="ky-auth-qr"><canvas aria-label="[^"]+ pairing code"><\/canvas><\/div>/);
    const qrRule = css.match(/\.ky-auth-qr\s*\{[^}]*\}/)?.[0] ?? '';
    expect(qrRule).toContain('display: flex');
    expect(qrRule).toContain('justify-content: center');
    const pairingRules = css.match(/\.ky-auth-(?:qr|pairing|copy)[^{]*\{[^}]*\}/g) ?? [];
    expect(pairingRules.length).toBeGreaterThanOrEqual(7);
    for (const rule of pairingRules) {
      expect(rule).not.toMatch(/#[0-9a-f]{3,8}\b|\brgba?\(/i);
    }
    expect(source).toMatch(/QRCode\.toCanvas\([^)]*margin:\s*[4-9]/);
  });

  it('copies pairing values and fails closed when the clipboard is unavailable', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    expect(await copyPairingValue(base.userId)).toBe(true);
    expect(writeText).toHaveBeenCalledWith(base.userId);

    vi.stubGlobal('navigator', { clipboard: { writeText: vi.fn().mockRejectedValue(new Error('denied')) } });
    expect(await copyPairingValue(base.userId)).toBe(false);

    vi.stubGlobal('navigator', {});
    expect(await copyPairingValue(base.userId)).toBe(false);
  });

  it('shows the number to choose at the large .match size, not as body text', () => {
    const html = renderToStaticMarkup(<MatchDigits digits="11" />);
    expect(html).toMatch(/<div class="match" role="status"><b>11<\/b><span>/);
    expect(html).not.toContain('ky-auth-note');
    expect(source).toContain('<MatchDigits digits={digits} />');
    const size = css.match(/\.match b\s*\{[^}]*font-size:\s*([\d.]+)rem/)?.[1];
    expect(Number(size)).toBeGreaterThanOrEqual(3);
  });

  it('tells a setup that can go on from one that is over', () => {
    const signup = 'https://signup.example.test/trial';
    const link = `href="${signup}"`, signIn = 'href="/">Sign in</a>';
    const paused = renderToStaticMarkup(<ExpiredView over={false} signup={signup} />);
    expect(paused).toContain('Sign in to continue');
    expect(paused).toContain(signIn);
    expect(paused).not.toContain(link);
    const over = renderToStaticMarkup(<ExpiredView over signup={signup} />);
    expect(over).toContain('Please start again');
    expect(over).toContain(link);
    expect(over).not.toContain(signIn);
    // A tab that never learned the deadline offers both.
    const unknown = renderToStaticMarkup(<ExpiredView over={undefined} signup={signup} />);
    expect(unknown).toContain(signIn);
    expect(unknown).toContain(link);
    // Without a configured page the text still says what to do.
    expect(renderToStaticMarkup(<ExpiredView over />)).toContain('Go back to the signup page and sign up again.');
    // A setup link that is spent or too old lands there too, not on "Ask for a new one".
    expect(source).toContain('onInvalid={() => { setRegistered(true); expire(); }}');
  });

  it('routes every invalid_setup from a step to the expiry view', () => {
    expect(isInvalidSetup(new ApiError(401, { error: 'invalid_setup' }))).toBe(true);
    expect(isInvalidSetup(new ApiError(400, { error: 'proof_rejected' }))).toBe(false);
    expect(isInvalidSetup(new ApiError(500, { error: 'invalid_setup' }))).toBe(false);
    expect(isInvalidSetup(new Error('invalid_setup'))).toBe(false);
    expect(source).toMatch(/if \(isInvalidSetup\(err\)\) return expire\(\);/);
  });
});
