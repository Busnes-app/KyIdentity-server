import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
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
vi.mock('./AccountLinkView', () => ({ AccountLinkView: () => null }));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiJson }));
const held = vi.hoisted(() => ({ blocked: false, call: false }));
vi.mock('../pow', () => ({ usePoW: (purpose: string) => ({ state: { purpose }, take: async () => purpose, retry: () => {}, blocked: held.blocked || (held.call && purpose === 'forgot') }) }));
vi.mock('./PoWCheck', () => ({ PoWCheck: ({ id, state }: { id?: string; state: { purpose: string } }) => `[${id ?? 'main'}:${state.purpose}]`, heldButton: (blocked: boolean, id = 'main') => (blocked ? { 'aria-describedby': id } : {}) }));
vi.mock('../webauthn', async () => ({
  ...await vi.importActual<typeof import('../webauthn')>('../webauthn'),
  isPasskeySupported: () => true,
  getPasskeyAssertion: async (_options: unknown, _signal: unknown, verification: string) => ({ response: verification }),
}));

import { AccountLinkView } from './AccountLinkView';
import { ForgotPassword, RecoverLink } from './ForgotPassword';
import { dropTicket, keptTicket } from '../recoveryTicket';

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
let page: () => ReactNode;
let sent: { path: string; body?: unknown; proof?: string | null }[];
let answers: Record<string, unknown>;
const html = () => renderToStaticMarkup(tree);
const settle = () => new Promise((done) => setTimeout(done, 0));
const back = vi.fn();

async function open(component: () => ReactNode) {
  page = component;
  const render = () => {
    hooks.beginRender();
    tree = page();
    hooks.commitEffects();
  };
  hooks.setRerender(render);
  render();
  await settle();
}
async function type(id: string, value: string) {
  (find(tree, (el) => el.props.id === id)!.props.onChange as (e: unknown) => void)({ target: { value } });
  await settle();
}
async function submit() {
  (find(tree, (el) => el.type === 'form')!.props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} });
  await settle();
}
async function click(label: string) {
  (find(tree, (el) => el.type === 'button' && el.props.children === label)!.props.onClick as () => void)();
  await settle();
}
const posts = () => sent.filter((s) => s.body);
const reset = () => find(tree, (el) => el.type === AccountLinkView)?.props;

beforeEach(() => {
  hooks.reset();
  dropTicket();
  Object.assign(held, { blocked: false, call: false });
  back.mockReset();
  sent = [];
  answers = { options: { sms: true, voice: true, countries: ['US'] }, start: { success: true }, redeem: { ticket: 'tick', notice: 'Not your encrypted data.' }, 'passkey/begin': { publicKey: { challenge: 'c' } }, 'passkey/finish': { ticket: 'key', notice: 'n' } };
  apiJson.mockReset().mockImplementation(async (path: string, parse: (v: unknown) => unknown, init?: { body?: string; proof?: () => Promise<string | null> }) => {
    const name = path.replace('/api/auth/recovery/', '');
    sent.push({ path: name, body: init?.body && JSON.parse(init.body), proof: await init?.proof?.() });
    const answer = answers[name];
    if (answer instanceof Error) throw answer;
    return name.startsWith('passkey/begin') ? answer : parse(answer);
  });
});

describe('a forgotten password on the hosted sign-in', () => {
  const form = () => ForgotPassword({ address: 'ada@example.test', onBack: back });

  it('asks for a link by email and says the same whatever the details were', async () => {
    await open(form);
    expect(html()).toContain('value="ada@example.test"');
    await type('recovery-contact', ' me@example.net ');
    await submit();
    expect(posts()).toEqual([{ path: 'start', body: { address: 'ada@example.test', kind: 'email', contact: 'me@example.net', delivery: 'sms' }, proof: 'forgot' }]);
    expect(html()).toContain('If those details match, a link is on its way to me@example.net.');
    expect(html()).toContain('15 minutes');
    await click('Check the details');
    expect(html()).toContain('value=" me@example.net "');
    await click('Back to sign in');
    expect(back).toHaveBeenCalledOnce();
  });

  it('takes a texted code, or a call, to the new password', async () => {
    await open(form);
    (find(tree, (el) => el.type === 'input' && el.props.name === 'recovery-kind' && el.props.checked === false)!.props.onChange as () => void)();
    await settle();
    await type('recovery-contact', '+1 202 555 0143');
    await submit();
    expect(html()).toContain('valid for 5 minutes');
    await click('Call this number instead');
    await type('recovery-code', '123456');
    answers.redeem = new ApiError(401, { error: 'recovery_failed' });
    await submit();
    expect(html()).toContain('role="alert"');
    expect(reset()).toBeUndefined();
    answers.redeem = { ticket: 'tick', notice: 'Not your encrypted data.' };
    await submit();
    expect(posts().map((p) => [p.path, (p.body as { delivery?: string }).delivery, p.proof])).toEqual([
      ['start', 'sms', 'forgot'], ['start', 'call', 'forgot'], ['redeem', undefined, 'recovery'], ['redeem', undefined, 'recovery']]);
    expect(posts()[3].body).toEqual({ address: 'ada@example.test', code: '123456' });
    expect(reset()).toMatchObject({ kind: 'recovery_ticket', token: 'tick', notice: 'Not your encrypted data.' });
  });

  it('says why a call has to wait', async () => {
    await open(form);
    (find(tree, (el) => el.type === 'input' && el.props.name === 'recovery-kind' && el.props.checked === false)!.props.onChange as () => void)();
    await settle();
    await type('recovery-contact', '+1 202 555 0143');
    await submit();
    held.call = true;
    await type('recovery-code', '1');
    expect(html()).toContain('[main:recovery]');
    expect(html()).toContain('[ky-pow-call:forgot]');
    expect(find(tree, (el) => el.props.children === 'Call this number instead')!.props['aria-describedby']).toBe('ky-pow-call');
  });

  it('offers only what the server can send', async () => {
    answers.options = { sms: false, voice: false, countries: [] };
    await open(form);
    expect(html()).not.toContain('Text message');
    expect(html()).toContain('Recovery email');
  });

  it('takes a passkey that verified its user, and asks for the address first', async () => {
    await open(form);
    await click('Use a passkey instead');
    expect(posts().at(-1)).toEqual({ path: 'passkey/finish', body: { address: 'ada@example.test', response: 'required' }, proof: undefined });
    expect(reset()).toMatchObject({ kind: 'recovery_ticket', token: 'key' });
    hooks.reset();
    sent = [];
    await open(() => ForgotPassword({ address: '', onBack: back }));
    await click('Use a passkey instead');
    expect(posts()).toEqual([]);
    expect(html()).toContain('Enter the address you sign in with first.');
  });
});

describe('the page a mailed recovery link opens', () => {
  it('spends the link only on Continue', async () => {
    await open(() => RecoverLink({ token: 'link' }));
    expect(sent).toEqual([]);
    held.blocked = true;
    await open(() => RecoverLink({ token: 'link' }));
    await submit();
    expect(sent).toEqual([]);
    held.blocked = false;
    await open(() => RecoverLink({ token: 'link' }));
    await submit();
    expect(sent).toEqual([{ path: 'redeem', body: { token: 'link' }, proof: 'recovery' }]);
    expect(reset()).toMatchObject({ kind: 'recovery_ticket', token: 'tick' });
  });

  it('goes on after a reload with what the link bought, until that is used up', async () => {
    const replaceState = vi.fn();
    vi.stubGlobal('window', { history: { replaceState } });
    await open(() => RecoverLink({ token: 'link' }));
    await submit();
    expect(replaceState).toHaveBeenCalledWith(null, '', '/recover');
    hooks.reset();
    sent = [];
    await open(() => RecoverLink({ token: '' }));
    expect(reset()).toMatchObject({ kind: 'recovery_ticket', token: 'tick', notice: 'Not your encrypted data.' });
    expect(sent).toEqual([]);
    vi.useFakeTimers({ now: Date.now() + 10 * 60_000 });
    expect(keptTicket()).toBeNull();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    // A new link counts before anything kept.
    hooks.reset();
    await open(() => RecoverLink({ token: 'link' }));
    await submit();
    hooks.reset();
    await open(() => RecoverLink({ token: 'newer' }));
    expect(reset()).toBeUndefined();
  });

  it('says when a link no longer works, and when there is none', async () => {
    answers.redeem = new ApiError(401, { error: 'recovery_failed' });
    await open(() => RecoverLink({ token: 'old' }));
    await submit();
    expect(html()).toContain('role="alert"');
    hooks.reset();
    await open(() => RecoverLink({ token: '' }));
    expect(html()).toContain('Open the full link from the email.');
  });
});
