import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const apiJson = vi.hoisted(() => vi.fn());
vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
}));
vi.mock('../ky-ui/brand-build.json', async () => await vi.importActual('../ky-ui/brand-build-krotri.json'));
vi.mock('./AuthFrame', () => ({ AuthFrame: ({ children }: { children?: ReactNode }) => children }));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiJson }));
vi.mock('../pow', () => ({ usePoW: () => ({ state: {}, take: async () => '', retry: () => {}, blocked: false }) }));
vi.mock('./PoWCheck', () => ({ PoWCheck: () => null, heldButton: () => ({}) }));
vi.mock('../opaque', async () => ({ ...await vi.importActual<typeof import('../opaque')>('../opaque'), opaqueRegister: async () => ({ registrationRecord: 'r' }) }));
vi.mock('../webauthn', () => ({ isPasskeySupported: () => true, createPasskey: async () => ({ credentialId: 'c' }) }));

import krotri from '../ky-ui/brand-build-krotri.json';
import { AccountLinkView } from './AccountLinkView';
import { HostedPasskeySignup } from './HostedPasskeySignup';
import { SetupAgreement } from './SetupAgreement';

type Element = ReactElement<Record<string, unknown>>;
// SetupAgreement has no hooks of its own, so its tree can be looked into.
function find(node: ReactNode, match: (el: Element) => boolean): Element | undefined {
  if (Array.isArray(node)) {
    for (const child of node) { const found = find(child, match); if (found) return found; }
    return undefined;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  if (match(node)) return node;
  return find(node.type === SetupAgreement ? SetupAgreement(node.props as Parameters<typeof SetupAgreement>[0]) : node.props.children as ReactNode, match);
}

const documents = { eula_version: '2026-12-20', privacy_version: '2026-12-21' };
let tree: ReactNode;
let view: () => ReactNode;
let needed: unknown;
let refuse: string;
const settle = () => vi.advanceTimersByTimeAsync(0);
const render = () => { hooks.beginRender(); tree = view(); hooks.commitEffects(); };
const show = async (next: () => unknown) => { view = next as () => ReactNode; render(); await settle(); };
const html = () => renderToStaticMarkup(tree);
const box = () => find(tree, el => el.props.id === 'setup-agreement');
const link = (url: string) => find(tree, el => el.type === 'a' && el.props.href === url)!;
const act = async (el: Element, handler: string, event: unknown = {}) => { (el.props[handler] as (e: unknown) => void)(event); await settle(); };
const tick = () => act(box()!, 'onChange', { target: { checked: true } });
const button = () => find(tree, el => el.type === 'button' && el.props.className === 'ky-auth-submit')!;
const sent = (path: string) => apiJson.mock.calls.filter(([p]) => p === path).map(([, , init]) => JSON.parse((init as { body: string }).body) as Record<string, unknown>);
const finish = '/api/auth/opaque/register/finish';
const question = '/api/auth/setup/agreement';

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal('window', { location: { search: '', hash: '#grant=g', pathname: '/enroll-passkey' }, history: { replaceState: () => {} } });
  hooks.reset();
  hooks.setRerender(render);
  needed = documents;
  refuse = '';
  apiJson.mockReset().mockImplementation(async (path: string, parse: (v: unknown) => unknown) => {
    if (path === question) return parse({ agreement: needed });
    if (path === refuse) throw new ApiError(409, { error: 'agreement_required', error_description: 'Open the current documents' });
    return path.endsWith('begin') ? { username: 'mia@x.test' } : parse({ success: true, username: 'mia' });
  });
});
afterEach(() => { hooks.reset(); vi.useRealTimers(); vi.unstubAllGlobals(); });

const activation = () => AccountLinkView({ kind: 'activation', token: 't' });
const submit = async () => {
  for (const id of ['new-password', 'confirm-password']) await act(find(tree, el => el.props.id === id)!, 'onChange', { target: { value: 'a long enough chosen password' } });
  await act(find(tree, el => el.type === 'form')!, 'onSubmit', { preventDefault: () => {} });
};

describe('the agreement at first setup', () => {
  it('keeps the box greyed out until both documents were opened, and setup until it is ticked', async () => {
    await show(activation);
    expect(sent(question)).toEqual([{ kind: 'activation', token: 't' }]);
    expect(box()!.props).toMatchObject({ disabled: true, checked: false, 'aria-describedby': 'setup-agreement-hint' });
    expect(html()).toContain('first open the EULA and the Privacy Policy above');
    await submit();
    expect(sent(finish)).toEqual([]);

    await act(link(krotri.legal.eula), 'onClick');
    expect(box()!.props.disabled).toBe(true);
    expect(html()).toContain('first open the Privacy Policy above');
    await act(link(krotri.legal.privacy), 'onClick');
    expect(box()!.props).toMatchObject({ disabled: false, checked: false });
    expect(button().props.disabled).toBe(true);
    await submit();
    expect(sent(finish)).toEqual([]);

    await tick();
    expect(button().props.disabled).toBe(false);
    await submit();
    expect(sent(finish)[0]).toMatchObject({ agreement: documents });
    expect(html()).toContain('Your account is ready');
  });

  it('counts a middle click but no other extra button', async () => {
    await show(activation);
    await act(link(krotri.legal.eula), 'onClick');
    await act(link(krotri.legal.privacy), 'onAuxClick', { button: 2 });
    expect(box()!.props.disabled).toBe(true);
    await act(link(krotri.legal.privacy), 'onAuxClick', { button: 1 });
    expect(box()!.props.disabled).toBe(false);
  });

  // The keyboard's Enter on a link and Space on a box are the browser's own click and change, so
  // the page must use plain ones, in reading order, with the links outside the label.
  it('uses a plain link and box, with the links outside the label', async () => {
    await show(activation);
    for (const url of [krotri.legal.eula, krotri.legal.privacy]) {
      expect(link(url).props).toMatchObject({ target: '_blank', rel: 'noopener noreferrer' });
      expect(link(url).props.tabIndex).toBeUndefined();
    }
    expect(html()).toContain('<label for="setup-agreement">I agree to the EULA, and I have read the Privacy Policy.</label>');
    expect(html().indexOf(krotri.legal.privacy)).toBeLessThan(html().indexOf('type="checkbox"'));
  });

  it('asks again with a fresh box when the server refuses', async () => {
    await show(activation);
    await act(link(krotri.legal.eula), 'onClick');
    await act(link(krotri.legal.privacy), 'onClick');
    await tick();
    refuse = finish;
    needed = { ...documents, eula_version: '2027-01-01' };
    await submit();
    expect(sent(question)).toHaveLength(2);
    expect(box()!.props).toMatchObject({ disabled: true, checked: false });
    expect(html()).toContain('role="alert"');
    refuse = '';
    await act(link(krotri.legal.eula), 'onClick');
    await act(link(krotri.legal.privacy), 'onClick');
    await tick();
    await submit();
    expect(sent(finish)[1]).toMatchObject({ agreement: { eula_version: '2027-01-01' } });
  });

  it('shows no box to the holder who agreed at sign-up', async () => {
    needed = null;
    await show(() => AccountLinkView({ kind: 'onboarding_grant', token: 't' }));
    expect(sent(question)).toEqual([{ kind: 'onboarding_grant', token: 't' }]);
    expect(box()).toBeUndefined();
    await submit();
    expect(sent(finish)[0]).not.toHaveProperty('agreement');
  });

  it('goes on without an answer, because the server refuses by itself', async () => {
    apiJson.mockImplementationOnce(async () => { throw new TypeError('offline'); });
    await show(activation);
    expect(box()).toBeUndefined();
    refuse = finish;
    await submit();
    expect(box()!.props.checked).toBe(false);
  });

  it.each(['reset', 'recovery_ticket'] as const)('asks nothing at a %s', async (kind) => {
    await show(() => AccountLinkView({ kind, token: 't' }));
    expect(apiJson).not.toHaveBeenCalled();
    expect(button().props.disabled).toBe(false);
  });

  it('comes before the passkey is made', async () => {
    const begin = '/api/auth/hosted-passkey/enroll/begin';
    await show(HostedPasskeySignup);
    expect(sent(question)).toEqual([{ kind: 'hosted_passkey', token: 'g' }]);
    expect(button().props.disabled).toBe(true);
    await act(button(), 'onClick');
    expect(sent(begin)).toEqual([]);
    await act(link(krotri.legal.eula), 'onClick');
    await act(link(krotri.legal.privacy), 'onClick');
    await tick();
    await act(button(), 'onClick');
    expect(sent(begin)).toEqual([{ grant: 'g', agreement: documents }]);
    expect(sent('/api/auth/hosted-passkey/enroll/finish')[0]).toMatchObject({ grant: 'g', agreement: documents });
  });
});
