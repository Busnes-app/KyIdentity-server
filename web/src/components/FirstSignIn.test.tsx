import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const apiJson = vi.hoisted(() => vi.fn());
const typedInto = vi.hoisted(() => [] as string[]);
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
  opaqueLogin: async (password: string, start: (ke1: string) => Promise<unknown>) => { typedInto.push(password); await start('ke1'); return 'ke3'; },
  opaqueRegister: async () => ({ record: 'r' }),
}));

import { AccountLinkView } from './AccountLinkView';
import { HOLD_MS } from '../firstSignIn';
import { LoginView } from './LoginView';

type Element = ReactElement<Record<string, unknown>>;
function find(node: ReactNode, match: (el: Element) => boolean): Element | undefined {
  if (Array.isArray(node)) {
    for (const child of node) { const found = find(child, match); if (found) return found; }
    return undefined;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  return match(node) ? node : find(node.props.children as ReactNode, match);
}

const typed = { username: 'mia', password: 'a long enough chosen password' };
let tree: ReactNode;
let view: () => ReactNode;
let finish: () => unknown;
const replaceState = vi.fn();
const html = () => renderToStaticMarkup(tree);
const settle = () => vi.advanceTimersByTimeAsync(0);
const render = () => { hooks.beginRender(); tree = view(); hooks.commitEffects(); };
const show = (next: () => unknown) => { view = next as () => ReactNode; render(); };
const submit = async () => {
  (find(tree, el => el.type === 'form')!.props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} });
  await settle();
};

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal('window', { location: { search: '', href: '/activate' }, history: { replaceState } });
  hooks.reset();
  hooks.setRerender(render);
  typedInto.length = 0;
  replaceState.mockReset();
  apiJson.mockReset().mockImplementation(async (path: string, parse: (v: unknown) => unknown) => {
    if (path.endsWith('/start')) return { handle: 'h', ke2: 'ke2' };
    const answer = finish();
    return path.includes('/register/') ? parse(answer) : answer;
  });
});
afterEach(() => { hooks.reset(); vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('the sign-in right after an activation', () => {
  const restricted = { id: 'u1', username: 'mia', enrollment: { required: true, enrolled: false, restricted: true, allowedMethods: ['webauthn'] } };

  it('starts by itself and hands a restricted session on without a reload', async () => {
    finish = () => ({ success: true, user: restricted });
    const onLoginSuccess = vi.fn();
    show(() => LoginView({ onLoginSuccess, initial: typed }));
    expect(html()).toContain('Signing you in');
    expect(html()).toContain('<strong>mia</strong>');
    expect(html()).not.toContain('id="password"');
    await settle();
    expect(typedInto).toEqual([typed.password]);
    expect(onLoginSuccess).toHaveBeenCalledExactlyOnceWith(restricted, typed);
    expect(replaceState).toHaveBeenCalledWith(null, '', '/');
    expect(window.location.href).toBe('/activate');
  });

  it('shows the ordinary form with the reason when it fails', async () => {
    finish = () => { throw new ApiError(401, { error: 'invalid_credentials', message: 'Wrong name or password' }); };
    const onLoginSuccess = vi.fn();
    show(() => LoginView({ onLoginSuccess, initial: typed }));
    await settle();
    expect(html()).toContain('role="alert"');
    expect(html()).toContain('id="password"');
    await vi.advanceTimersByTimeAsync(60_000);
    expect(typedInto).toHaveLength(1);
    expect(onLoginSuccess).not.toHaveBeenCalled();
  });

  it('forgets the filled-in password when left standing, but never one typed since', async () => {
    finish = () => { throw new ApiError(401, { error: 'invalid_credentials' }); };
    const value = () => find(tree, el => el.props.id === 'password')!.props.value;
    show(() => LoginView({ onLoginSuccess: vi.fn(), initial: typed }));
    await vi.advanceTimersByTimeAsync(HOLD_MS - 1);
    expect(value()).toBe(typed.password);
    await vi.advanceTimersByTimeAsync(1);
    expect(value()).toBe('');

    hooks.reset();
    hooks.setRerender(render);
    show(() => LoginView({ onLoginSuccess: vi.fn(), initial: typed }));
    await settle();
    (find(tree, el => el.props.id === 'password')!.props.onChange as (e: unknown) => void)({ target: { value: 'another' } });
    await vi.advanceTimersByTimeAsync(HOLD_MS);
    expect(value()).toBe('another');
  });

  it('only fills in the name when no password is held', async () => {
    show(() => LoginView({ onLoginSuccess: vi.fn(), initial: { username: 'mia', password: '' } }));
    await vi.advanceTimersByTimeAsync(1000);
    expect(typedInto).toEqual([]);
    expect(find(tree, el => el.props.id === 'username')!.props.value).toBe('mia');
  });
});

describe('an activation link', () => {
  const fill = async () => {
    for (const el of ['password', 'confirm']) {
      const input = find(tree, node => node.type === 'input' && String(node.props.id).toLowerCase().includes(el));
      (input!.props.onChange as (e: unknown) => void)({ target: { value: typed.password } });
      await settle();
    }
  };

  it('goes on to the sign-in of the account the server names', async () => {
    finish = () => ({ success: true, username: 'mia' });
    const onActivated = vi.fn();
    show(() => AccountLinkView({ kind: 'activation', token: 't', onActivated }));
    await fill();
    await submit();
    expect(onActivated).toHaveBeenCalledExactlyOnceWith(typed);
    // The self-hosted build has no documents to agree to and doesn't ask for any.
    expect(html()).not.toContain('checkbox');
    expect(apiJson.mock.calls.map(([path]) => path as string)).toEqual(['/api/auth/opaque/register/finish']);
  });

  it('keeps its own last page where nobody takes over', async () => {
    finish = () => ({ success: true, username: 'mia' });
    show(() => AccountLinkView({ kind: 'activation', token: 't' }));
    await fill();
    await submit();
    expect(html()).toContain('Your account is ready');
  });
});
