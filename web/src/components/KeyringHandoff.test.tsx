import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, fetchCSRF } from '../api';
import { cancelHandoff, completeHandoff, explainMissing, finishHandoff, loadHandoff, provisionApp, TRANSFER_ENDED } from '../keyringAPI';
import { CodeNotVerified } from './CodeNotVerified';
import { buildHandoffErrorURL } from '../keyringCrypto';
import { HandoffRecovery, NativeFallback, NativeReady } from './KeyringHandoff';
import { TransferRequest } from './TransferRequest';
import { names } from '../brand';

const done = { redirect_uri: 'https://app.example.test/callback', code: 'code-1', state: 'st' };

// Finds a button by its text in a rendered HandoffRecovery tree.
function button(node: ReactNode, text: string): ReactElement<{ onClick: () => void }> | undefined {
  if (Array.isArray(node)) return node.map(n => button(n, text)).find(Boolean);
  if (!isValidElement<{ children?: ReactNode; onClick?: () => void }>(node)) return undefined;
  if (node.type === 'button' && node.props.children === text) return node as ReactElement<{ onClick: () => void }>;
  return button(node.props.children, text);
}

describe('keyring handoff completion failures', () => {
  afterEach(() => { vi.unstubAllGlobals(); });

  it('a 503 during completion is retryable and a retry completes', async () => {
    const complete = vi.fn()
      .mockRejectedValueOnce(new ApiError(503, { error: 'Service unavailable' }))
      .mockResolvedValueOnce(done);
    const build = vi.fn((d: typeof done) => `${d.redirect_uri}?code=${d.code}`);

    const first = await finishHandoff(complete, build);
    expect(first.kind).toBe('retry');
    expect(build).not.toHaveBeenCalled();

    expect(await finishHandoff(complete, build)).toEqual({ kind: 'redirect', target: 'https://app.example.test/callback?code=code-1' });
  });

  it('offers try again and cancel before the interaction is consumed', () => {
    const onRetry = vi.fn();
    const onCancel = vi.fn();
    const tree = HandoffRecovery({ stage: 'retry', busy: false, restart: null, onRetry, onCancel });
    button(tree, 'Try again')?.props.onClick();
    button(tree, 'Cancel sign-in')?.props.onClick();
    expect(onRetry).toHaveBeenCalledOnce();
    expect(onCancel).toHaveBeenCalledOnce();
    expect(renderToStaticMarkup(tree)).not.toContain('Restart sign-in');
  });

  it('a sealing failure after completion offers a restart that carries no code', async () => {
    const outcome = await finishHandoff(() => Promise.resolve(done), () => Promise.reject(new Error('seal failed')));
    expect(outcome.kind).toBe('restart');
    if (outcome.kind !== 'restart') return;
    const restart = new URL(outcome.restart ?? '');
    expect(restart.origin + restart.pathname).toBe(done.redirect_uri);
    expect(restart.searchParams.get('error')).toBe('server_error');
    expect(restart.searchParams.get('state')).toBe('st');
    expect(restart.searchParams.has('code')).toBe(false);
    expect(restart.hash).toBe('');

    const replace = vi.fn();
    vi.stubGlobal('window', { location: { replace } });
    const tree = HandoffRecovery({ stage: 'restart', busy: false, restart: outcome.restart, onRetry: vi.fn(), onCancel: vi.fn() });
    button(tree, 'Restart sign-in')?.props.onClick();
    expect(replace).toHaveBeenCalledWith(outcome.restart);
    const html = renderToStaticMarkup(tree);
    expect(html).not.toContain('Try again');
    expect(html).toContain('Back to KyIdentity');
  });

  it('still offers a way out when the consumed interaction has no usable redirect', async () => {
    const outcome = await finishHandoff(() => Promise.resolve({ ...done, redirect_uri: '' }), () => { throw new Error('bad'); });
    expect(outcome).toMatchObject({ kind: 'restart', restart: null });
    const html = renderToStaticMarkup(HandoffRecovery({ stage: 'restart', busy: false, restart: null, onRetry: vi.fn(), onCancel: vi.fn() }));
    expect(html).toContain('Back to KyIdentity');
  });

  it('cancel deletes the live interaction and returns access_denied to the app', async () => {
    const fetch = vi.fn((path: string) => Promise.resolve(new Response(JSON.stringify(
      path === '/api/auth/csrf' ? { csrfToken: 'csrf' } : { redirect_uri: done.redirect_uri, state: 'st' },
    ), { status: 200 })));
    vi.stubGlobal('fetch', fetch);
    await fetchCSRF(true);
    fetch.mockClear();

    const cancelled = await cancelHandoff('ix-1');
    const [path, init] = fetch.mock.calls[0] as unknown as [string, RequestInit];
    expect(path).toBe('/api/user/keyring/handoff/ix-1');
    expect(init.method).toBe('DELETE');
    const target = new URL(buildHandoffErrorURL(cancelled.redirect_uri, cancelled.state, 'access_denied', 'cancelled'));
    expect(target.searchParams.get('error')).toBe('access_denied');
  });

  it('sends the device capability on complete and provision-app, and only there', async () => {
    const fetch = vi.fn((path: string) => Promise.resolve(new Response(JSON.stringify(
      path === '/api/auth/csrf' ? { csrfToken: 'csrf' } : done,
    ), { status: 200 })));
    vi.stubGlobal('fetch', fetch);
    await fetchCSRF(true);
    fetch.mockClear();

    await completeHandoff('ix-1', 'cap');
    await completeHandoff('ix-1');
    await provisionApp('ix-1', { keyring_version: 'r', key_version: 1, sealed: 's' }, 'cap');
    const calls = fetch.mock.calls as unknown as [string, RequestInit][];
    const header = (i: number) => new Headers(calls[i][1].headers).get('X-Ky-Keyring-Device');
    expect(calls.map(c => c[0])).toEqual([
      '/api/user/keyring/handoff/ix-1/complete', '/api/user/keyring/handoff/ix-1/complete', '/api/user/keyring/handoff/ix-1/provision-app',
    ]);
    expect([header(0), header(1), header(2)]).toEqual(['cap', null, 'cap']);
    expect(JSON.parse(String(calls[2][1].body))).toEqual({ keyring_version: 'r', key_version: 1, sealed: 's' });
  });

  it('every key page shows the unverified-code notice', () => {
    expect(renderToStaticMarkup(CodeNotVerified())).toBe('<p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Ky&#x27;s server for this page.</p>');
  });

  it('renders native tap-to-continue, 55s fallback anchor, expired timeout, and native restart anchor', () => {
    const onContinue = vi.fn();
    const onCancel = vi.fn();
    const readyTree = NativeReady({ appName: 'Krotri Chat', busy: false, onContinue, onCancel });
    button(readyTree, 'Continue to Krotri Chat')?.props.onClick();
    button(readyTree, 'Cancel sign-in')?.props.onClick();
    expect(onContinue).toHaveBeenCalledOnce();
    expect(onCancel).toHaveBeenCalledOnce();

    const target = 'https://chat.krotri.app/auth/android/callback?code=c1&state=s1#kh=abc';
    const timedHtml = renderToStaticMarkup(NativeFallback({
      state: { kind: 'timed', target, appName: 'Krotri Chat', actionLabel: 'Open Krotri Chat', remainingSec: 55 },
    }));
    expect(timedHtml).toContain('href="https://chat.krotri.app/auth/android/callback?code=c1&amp;state=s1#kh=abc"');
    expect(timedHtml).toContain('55s');

    const expiredHtml = renderToStaticMarkup(NativeFallback({
      state: { kind: 'expired', appName: 'Krotri Chat' },
    }));
    expect(expiredHtml).not.toContain('href=');
    expect(expiredHtml).toContain('Sign-in timed out');

    const nativeRestartHtml = renderToStaticMarkup(HandoffRecovery({
      stage: 'restart',
      busy: false,
      restart: 'https://chat.krotri.app/auth/android/callback?error=server_error&state=s1',
      nativeCallback: true,
      appName: 'Krotri Chat',
      onRetry: vi.fn(),
      onCancel: vi.fn(),
    }));
    expect(nativeRestartHtml).toContain('<a class="primary-btn" href="https://chat.krotri.app/auth/android/callback?error=server_error&amp;state=s1">Return to Krotri Chat</a>');
  });

  it('loadHandoff parses native_callback boolean', async () => {
    const pk = 'A'.repeat(1622);
    vi.stubGlobal('fetch', vi.fn(() => Promise.resolve(new Response(JSON.stringify({
      issuer: 'https://id.krotri.app',
      org_id: 'org-1',
      user_id: 'usr-1',
      keyring_version: '26142ca4-a93c-4dc3-b314-dad35b7fb82f',
      client_id: 'kymessages',
      app_name: 'Krotri Chat',
      redirect_uri: 'https://chat.krotri.app/auth/android/callback',
      state: 'st-1',
      keyring_pk: pk,
      nonce: 'n-1',
      wrappers: [],
      app_key: null,
      native_callback: true,
    }), { status: 200 }))));
    const loaded = await loadHandoff('ix-native');
    expect(loaded.native_callback).toBe(true);
  });
});

describe('approve from another trusted browser', () => {
  it('waits with the owner’s note in the build’s product name, then shows the six digits', () => {
    const onCancel = vi.fn();
    const waiting = TransferRequest({ sas: null, onCancel });
    const html = renderToStaticMarkup(waiting);
    expect(html).toContain('flex-direction:column');
    expect(html).toContain('We’ve let your trusted browsers know');
    expect(html).toContain(`On your other browser, open ${names.account} and sign in. The request appears there.`);
    expect(html).not.toMatch(/\d{3} \d{3}/);
    button(waiting, 'Cancel request')?.props.onClick();
    expect(onCancel).toHaveBeenCalledOnce();
    const checking = renderToStaticMarkup(TransferRequest({ sas: '000042', onCancel }));
    expect(checking).toContain('Check that your other browser shows');
    expect(checking).toContain('000 042');
    expect(checking).not.toContain('Waiting for approval');
  });

  it('a transfer 404 says the request ended in plain words; other errors pass through', async () => {
    await expect(explainMissing(Promise.reject(new ApiError(404, { error: 'This keyring item is unavailable.' })), TRANSFER_ENDED))
      .rejects.toThrow(TRANSFER_ENDED);
    const denied = new ApiError(403, { error: 'denied' });
    await expect(explainMissing(Promise.reject(denied), TRANSFER_ENDED)).rejects.toBe(denied);
    await expect(explainMissing(Promise.resolve('sealed'), TRANSFER_ENDED)).resolves.toBe('sealed');
  });
});
