import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const apiJson = vi.hoisted(() => vi.fn());

vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
}));
vi.mock('./AuthFrame', () => ({ AuthFrame: ({ children }: { children?: ReactNode }) => children }));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiJson }));
vi.mock('../pow', () => ({ usePoW: () => ({ state: {}, take: async () => '', retry: () => {}, blocked: false }) }));
vi.mock('./PoWCheck', () => ({ PoWCheck: () => null, heldButton: () => ({}) }));
vi.mock('../opaque', async () => ({
  ...await vi.importActual<typeof import('../opaque')>('../opaque'),
  opaqueLogin: async (_password: string, start: (ke1: string) => Promise<unknown>) => { await start('ke1'); return 'ke3'; },
}));

import { ForgotPassword } from './ForgotPassword';
import { LoginView } from './LoginView';

type Element = ReactElement<Record<string, unknown>>;

function find(node: ReactNode, match: (el: Element) => boolean): Element | undefined {
  if (Array.isArray(node)) {
    for (const child of node) {
      const found = find(child, match);
      if (found) return found;
    }
    return undefined;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  return match(node) ? node : find(node.props.children as ReactNode, match);
}

let tree: ReactNode;
let search = '';
const onLoginSuccess = vi.fn();
const html = () => renderToStaticMarkup(tree);
const settle = () => vi.advanceTimersByTimeAsync(0);

function render() {
  hooks.beginRender();
  tree = LoginView({ onLoginSuccess }) as ReactNode;
  hooks.commitEffects();
}

async function type(id: string, value: string) {
  const input = find(tree, el => el.props.id === id);
  (input!.props.onChange as (e: unknown) => void)({ target: { value } });
  await settle();
}

async function signIn() {
  const form = find(tree, el => el.type === 'form');
  void (form!.props.onSubmit as (e: unknown) => unknown)({ preventDefault: () => {} });
  await settle();
}

describe('the sign-in page after a phone approval that could not finish', () => {
  let requests: { digits: string; challengeId: string; mfaToken: string }[];
  let finish: () => unknown;
  let polled: unknown[];

  beforeEach(async () => {
    vi.useFakeTimers();
    vi.stubGlobal('window', { location: { search, href: '/' } });
    hooks.reset();
    onLoginSuccess.mockReset();
    requests = [{ digits: '42', challengeId: 'c1', mfaToken: 't1' }, { digits: '77', challengeId: 'c2', mfaToken: 't2' }];
    polled = [];
    apiJson.mockReset().mockImplementation(async (path: string, _parse: unknown, init?: { body?: string }) => {
      switch (path) {
        case '/api/auth/opaque/login/start': return { handle: 'h', ke2: 'ke2' };
        case '/api/auth/opaque/login/finish': {
          const { digits, ...push } = requests.shift()!;
          return { success: false, mfaRequired: true, mfaMethods: ['push'], matchDigits: digits, ...push };
        }
        case '/api/auth/mfa/push/poll': polled.push(JSON.parse(init!.body!)); return 'approved';
        case '/api/auth/mfa/push/finish': return finish();
        default: throw new ApiError(404, { error: 'not_found' });
      }
    });
    hooks.setRerender(render);
    render();
    await type('username', 'alice');
    await type('password', 'a password');
    await signIn();
    expect(html()).toContain('Waiting for approval.');
    expect(html()).toContain('<b>42</b>');
  });

  afterEach(() => {
    hooks.reset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('shows the sign-in form again when the approval no longer counts, and the next sign-in works', async () => {
    finish = () => { throw new ApiError(401, { error: 'mfa_not_approved' }); };
    await vi.advanceTimersByTimeAsync(2000);
    expect(html()).toContain('This approval no longer counts. Sign in again');
    expect(html()).toContain('id="password"');
    expect(html()).not.toContain('Waiting for approval.');
    // Nothing asks about the old request any more.
    await vi.advanceTimersByTimeAsync(10_000);
    expect(polled).toEqual([{ mfaToken: 't1', challengeId: 'c1' }]);

    finish = () => ({ success: true, user: { id: 'u1', username: 'alice' } });
    await signIn();
    expect(html()).toContain('<b>77</b>');
    expect(html()).not.toContain('no longer counts');
    await vi.advanceTimersByTimeAsync(2000);
    expect(polled.at(-1)).toEqual({ mfaToken: 't2', challengeId: 'c2' });
    expect(onLoginSuccess).toHaveBeenCalledWith({ id: 'u1', username: 'alice' }, { username: 'alice', password: 'a password' });
  });

  it('keeps the page and names the problem when the server failed', async () => {
    finish = () => { throw new ApiError(500, { error: 'internal_error' }); };
    await vi.advanceTimersByTimeAsync(2000);
    expect(html()).toContain('role="alert"');
    expect(html()).not.toContain('no longer counts');
    expect(html()).not.toContain('id="password"');
  });

  describe('on the way to an app', () => {
    beforeAll(() => { search = '?return_to=' + encodeURIComponent('/oauth/authorize?client_id=kypost'); });
    afterAll(() => { search = ''; });

    it.each([
      [{ paymentPaused: true, accountHolder: true }, 'You can export your data or settle the payment.'],
      [{ paymentPaused: true }, 'Ask the person who manages your plan about the payment.'],
      [{ exportUntil: 4102444800, endReason: 'plan' as const }, 'Your plan has ended, so your organisation is being deleted.'],
      [{ exportUntil: 4102444800 }, `You can export your data until ${new Date(4102444800_000).toLocaleString()}.`],
    ])('tells an export-only sign-in why before it goes on (%o)', async (why, text) => {
      finish = () => ({ success: true, user: { id: 'u1', username: 'alice', enrollment: { exportOnly: true, ...why } } });
      await vi.advanceTimersByTimeAsync(2000);
      expect(html()).toContain(text);
      expect(html()).toContain('This sign-in lasts one hour.');
      expect(window.location.href).toBe('/');
      (find(tree, el => el.type === 'button' && el.props.children === 'Continue')!.props.onClick as () => void)();
      expect(window.location.href).toBe('/oauth/authorize?client_id=kypost');
      expect(onLoginSuccess).not.toHaveBeenCalled();
    });

    it('goes straight on for an ordinary sign-in', async () => {
      finish = () => ({ success: true, user: { id: 'u1', username: 'alice', enrollment: { restricted: false } } });
      await vi.advanceTimersByTimeAsync(2000);
      expect(window.location.href).toBe('/oauth/authorize?client_id=kypost');
    });
  });
});

describe('the way to a forgotten password', () => {
  const link = () => find(tree, el => el.type === 'button' && el.props.children === 'Forgot your password?');
  const open = async (search: string, hosted: boolean, inUse = false, refusal = new ApiError(404, { error: 'not_found' })) => {
    vi.useFakeTimers();
    vi.stubGlobal('window', { location: { search, href: '/' }, PublicKeyCredential: class {} });
    hooks.reset();
    apiJson.mockReset().mockImplementation(async (path: string, parse: (value: unknown) => unknown) => {
      if (path === '/api/auth/hosted-passkey/enabled' && hosted) return parse({ success: true, inUse });
      throw refusal;
    });
    hooks.setRerender(render);
    render();
    await settle();
  };
  afterEach(() => {
    hooks.reset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('is the recovery contact on hosted, also when an app sent the person here', async () => {
    await open('?interaction=i1', true);
    await type('username', 'ada@example.test');
    (link()!.props.onClick as () => void)();
    await settle();
    expect(find(tree, el => el.type === ForgotPassword)?.props.address).toBe('ada@example.test');
    (find(tree, el => el.type === ForgotPassword)!.props.onBack as () => void)();
    await settle();
    expect(html()).toContain('id="password"');
  });

  it('leaves out the passkey button until an account signs in with a passkey alone', async () => {
    const button = () => find(tree, el => el.type === 'button' && el.props.children === 'Sign in with a passkey');
    await open('', true);
    expect(link()).toBeDefined();
    expect(button()).toBeUndefined();
    await open('', true, true);
    expect(button()).toBeDefined();
    // Not knowing is no reason to hide the only way in somebody may have.
    await open('', false, false, new ApiError(503, { error: 'unavailable' }));
    expect(button()).toBeDefined();
    await open('', false);
    expect(button()).toBeUndefined();
  });

  it('stays the emailed link on a server without recovery contacts', async () => {
    await open('?interaction=i1', false);
    expect(link()).toBeUndefined();
    await open('', false);
    (link()!.props.onClick as () => void)();
    await settle();
    expect(find(tree, el => el.type === ForgotPassword)).toBeUndefined();
    expect(html()).toContain('id="forgot-identifier"');
  });
});

describe('the link for somebody without an account', () => {
  const page = 'https://signup.example.test/trial';
  const link = () => find(tree, el => el.type === 'a' && el.props.children === 'Create an account');
  const details = { appName: 'Mail', username: '', requiresMFA: false, requiresPasskey: false };
  const open = async (search: string, brand: () => Promise<Response>, request?: object) => {
    vi.useFakeTimers();
    vi.stubGlobal('window', { location: { search, href: '/login' } });
    vi.stubGlobal('fetch', vi.fn(brand));
    hooks.reset();
    apiJson.mockReset().mockImplementation(async (path: string, parse: (value: unknown) => unknown) => {
      if (path === '/api/auth/authorization/i1' && request) return parse(request);
      if (path === '/api/auth/hosted-passkey/enabled') return parse({ success: true, inUse: false });
      if (path === '/api/auth/opaque/login/start') return { handle: 'h', ke2: 'ke2' };
      if (path === '/api/auth/opaque/login/finish') return { success: false, mfaRequired: true, mfaToken: 't1', mfaMethods: ['totp'] };
      if (path === '/api/auth/authorization/cancel') return parse({ success: true });
      throw new ApiError(400, { error: 'invalid_interaction' });
    });
    hooks.setRerender(render);
    render();
    await settle();
  };
  const named = async () => Response.json({ hosted: true, signup: page });
  afterEach(() => {
    hooks.reset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('goes to the page the server names, with nothing added and in the same tab', async () => {
    await open('', named);
    await type('username', 'ada@example.test');
    expect(link()!.props).toEqual({ className: 'ky-auth-link', href: page, referrerPolicy: 'no-referrer', children: 'Create an account' });
    expect(html()).toContain('New to Ky? <a');
    await open('?interaction=i1', named, { ...details, phoneApp: false });
    expect(link()!.props.href).toBe(page);
  });

  it('is left out when the server names no page, cannot be asked or has not answered', async () => {
    for (const brand of [
      async () => Response.json({ hosted: false }),
      async () => Response.json({}, { status: 503 }),
      async () => { throw new TypeError('offline'); },
      () => new Promise<Response>(() => {}),
    ]) {
      await open('', brand);
      expect(link()).toBeUndefined();
      expect(html()).not.toContain('New to');
      // Signing in goes on as ever.
      await type('username', 'ada@example.test');
      await type('password', 'a password');
      await signIn();
      expect(html()).toContain('id="totp-code"');
    }
  });

  it.each([
    ['a phone app asked', { ...details, phoneApp: true }],
    ['an older server does not say who asked', details],
    ['the request could not be read', undefined],
    ['the account is already known', { ...details, username: 'ada', phoneApp: false }],
  ])('is left out when %s', async (_why, request) => {
    await open('?interaction=i1', named, request);
    expect(html()).toContain('id="password"');
    expect(link()).toBeUndefined();
  });

  it('stays away after a phone app\'s request ran out and was cancelled', async () => {
    const cancel = async () => {
      (find(tree, el => el.type === 'button' && el.props.children === 'Cancel sign-in')!.props.onClick as () => void)();
      await settle();
    };
    await open('?interaction=i1', named, { ...details, phoneApp: false });
    await cancel();
    expect(window.location.href).toBe('/');
    await open('?interaction=i1', named, { ...details, phoneApp: true });
    await cancel();
    expect(window.location.href).toBe('/?from=app');
    await open('?from=app', named);
    expect(link()).toBeUndefined();
  });

  it('is on the first view only', async () => {
    await open('', named);
    (find(tree, el => el.type === 'button' && el.props.children === 'Forgot your password?')!.props.onClick as () => void)();
    await settle();
    expect(link()).toBeUndefined();
    await open('', named);
    await type('username', 'ada@example.test');
    await type('password', 'a password');
    expect(link()).toBeDefined();
    await signIn();
    expect(html()).toContain('id="totp-code"');
    expect(link()).toBeUndefined();
    (find(tree, el => el.type === 'button' && el.props.children === 'Use a recovery code')!.props.onClick as () => void)();
    await settle();
    expect(html()).toContain('id="recovery-code"');
    expect(link()).toBeUndefined();
  });
});

describe('cancelling a sign-in an app asked for', () => {
  const app = 'https://drive.example/cb?error=access_denied&state=s1';
  let cancel: () => unknown;
  let replace: ReturnType<typeof vi.fn>;
  const press = async () => {
    (find(tree, el => el.type === 'button' && el.props.children === 'Cancel sign-in')!.props.onClick as () => void)();
    await settle();
  };

  beforeEach(async () => {
    vi.useFakeTimers();
    replace = vi.fn();
    // redirect_uri in the page's own address must never matter.
    vi.stubGlobal('window', { location: { search: '?interaction=i1&redirect_uri=https%3A%2F%2Fevil.example', href: '/login', replace } });
    hooks.reset();
    apiJson.mockReset().mockImplementation(async (path: string, parse: (value: unknown) => unknown) => {
      if (path === '/api/auth/authorization/i1') return parse({ appName: 'Drive', username: '', requiresMFA: false, requiresPasskey: false });
      if (path === '/api/auth/authorization/cancel') return parse(cancel());
      throw new ApiError(404, { error: 'not_found' });
    });
    hooks.setRerender(render);
    render();
    await settle();
  });
  afterEach(() => {
    hooks.reset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('returns to a web app with the address the server gave', async () => {
    cancel = () => ({ success: true, returnTo: app, nativeCallback: false });
    await press();
    expect(replace.mock.calls).toEqual([[app]]);
    expect(html()).not.toContain('Sign-in cancelled');
  });

  it.each(['https://drive.example/auth/android/callback?error=access_denied&state=s1', 'com.example.drive:/cb?error=access_denied&state=s1'])('offers a phone app as a link and does not go there by itself (%s)', async target => {
    cancel = () => ({ success: true, returnTo: target, nativeCallback: true });
    await press();
    expect(replace).not.toHaveBeenCalled();
    expect(find(tree, el => el.type === 'a')!.props.href).toBe(target);
    expect(html()).toContain('Return to Drive');
  });

  it('stays here when the request was no longer live', async () => {
    cancel = () => ({ success: true });
    await press();
    expect(replace).not.toHaveBeenCalled();
    expect(window.location.href).toBe('/?from=app');
  });

  it('keeps the form and says so when cancelling failed', async () => {
    cancel = () => { throw new ApiError(500, { error: 'internal_error' }); };
    await press();
    expect(replace).not.toHaveBeenCalled();
    expect(window.location.href).toBe('/login');
    expect(html()).toContain('role="alert"');
  });
});
