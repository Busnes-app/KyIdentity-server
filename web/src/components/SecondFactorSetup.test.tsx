import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';
import type { User } from '../types';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const mocks = vi.hoisted(() => ({
  apiJson: vi.fn(), verifyStepUp: vi.fn(), requestGrant: vi.fn(), createPasskey: vi.fn(), supported: true,
}));
vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
}));
vi.mock('./AuthFrame', () => ({ AuthFrame: ({ children }: { children?: ReactNode }) => children }));
vi.mock('./GuidedOnboarding', () => ({
  PairingView: ({ pin }: { pin: string }) => `pairing ${pin}`, copyPairingValue: async () => true,
}));
vi.mock('./StepUpPrompt', () => ({
  useStepUp: () => ({ requestGrant: mocks.requestGrant, stepUpPrompt: null }),
  isCancelled: (err: unknown) => err instanceof Error && err.message === 'cancelled',
}));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiJson: mocks.apiJson }));
vi.mock('../stepUp', async () => ({ ...await vi.importActual<typeof import('../stepUp')>('../stepUp'), verifyStepUp: mocks.verifyStepUp }));
vi.mock('../webauthn', () => ({ createPasskey: mocks.createPasskey, isPasskeySupported: () => mocks.supported }));

import { SecondFactorSetup } from './SecondFactorSetup';

type Element = ReactElement<Record<string, unknown>>;
const text = (node: ReactNode): string => Array.isArray(node) ? node.map(text).join('')
  : isValidElement<Record<string, unknown>>(node) ? text(node.props.children as ReactNode)
  : typeof node === 'string' || typeof node === 'number' ? String(node) : '';
function find(node: ReactNode, match: (el: Element) => boolean): Element | undefined {
  if (Array.isArray(node)) {
    for (const child of node) { const found = find(child, match); if (found) return found; }
    return undefined;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  return match(node) ? node : find(node.props.children as ReactNode, match);
}

const typed = { username: 'mia', password: 'the typed password' };
let props: Parameters<typeof SecondFactorSetup>[0];
let tree: ReactNode;
let stepUpMethods: string[];
let devices: unknown[];
let calls: { path: string; body?: Record<string, unknown>; grant?: string }[];
const html = () => renderToStaticMarkup(tree);
const settle = () => vi.advanceTimersByTimeAsync(0);
const button = (label: string) => find(tree, el => el.type === 'button' && text(el.props.children as ReactNode) === label);
const click = async (label: string) => {
  const found = button(label);
  if (!found) throw new Error(`no button "${label}" in ${html()}`);
  (found.props.onClick as () => void)();
  await settle();
};
const render = () => { hooks.beginRender(); tree = SecondFactorSetup(props) as ReactNode; hooks.commitEffects(); };
const start = (allowedMethods: string[], over: Partial<typeof props> = {}, enrolled = false) => {
  props = {
    user: { id: 'u1', username: 'mia', enrollment: { required: true, enrolled, restricted: true, allowedMethods } } as unknown as User,
    credentials: typed, onReady: vi.fn(async () => true), onSignOut: vi.fn(), ...over,
  };
  render();
};
const went = (path: string) => calls.filter(c => c.path === path);

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal('window', { location: { origin: 'https://id.example.test' } });
  hooks.reset();
  hooks.setRerender(render);
  stepUpMethods = [];
  devices = [];
  calls = [];
  mocks.supported = true;
  mocks.verifyStepUp.mockReset().mockResolvedValue('held-grant');
  mocks.requestGrant.mockReset().mockResolvedValue('asked-grant');
  mocks.createPasskey.mockReset().mockResolvedValue({ credential: 'c' });
  mocks.apiJson.mockReset().mockImplementation(async (path: string, _parse: unknown, init?: { body?: string; stepUpToken?: string }) => {
    calls.push({ path, body: init?.body ? JSON.parse(init.body) : undefined, grant: init?.stepUpToken });
    if (path.startsWith('/api/auth/step-up/methods')) return stepUpMethods;
    switch (path) {
      case '/api/user/devices': return devices;
      case '/api/user/devices/pairing-token': return { pairingToken: 't', pinCode: '123456', qrPayload: '', expiresAt: Date.now() + 90_000 };
      case '/api/user/mfa/totp/setup': return { secret: 'SECRET', uri: 'otpauth://x' };
      case '/api/user/mfa/totp/enable': return ['code-one', 'code-two'];
      default: return {};
    }
  });
});
afterEach(() => { hooks.reset(); vi.useRealTimers(); vi.unstubAllGlobals(); });

describe('setting up the first second factor', () => {
  it('offers only what the policy permits and this browser can do', () => {
    start(['webauthn', 'totp']);
    expect(html()).toContain('Add a second factor');
    expect(html()).toContain('You are signed in as <strong>mia</strong>');
    expect(button('Use a passkey')).toBeDefined();
    expect(button('Use a code app')).toBeDefined();
    expect(html()).not.toContain('Use Ky');
    expect(button('Not now')).toBeUndefined();

    hooks.reset();
    mocks.supported = false;
    start(['webauthn']);
    expect(button('Use a passkey')).toBeUndefined();
    expect(html()).toContain('Open this page in a browser with passkey support');
  });

  it('makes a passkey with the password just typed and goes on to the sign-in', async () => {
    start(['webauthn']);
    await click('Use a passkey');
    expect(mocks.verifyStepUp.mock.calls[0]![0]).toMatchObject({ password: typed.password, operation: 'POST /api/user/passkeys/register/finish' });
    expect(mocks.requestGrant).not.toHaveBeenCalled();
    expect(went('/api/user/passkeys/register/finish')[0]!.grant).toBe('held-grant');
    expect(props.onReady).toHaveBeenCalledOnce();
    expect(html()).toContain('Signing you in again');
  });

  it('does not go on when the passkey was not made', async () => {
    start(['webauthn']);
    mocks.createPasskey.mockRejectedValue(new Error('No passkey was made'));
    await click('Use a passkey');
    expect(props.onReady).not.toHaveBeenCalled();
    expect(html()).toContain('No passkey was made');
    expect(button('Use a passkey')).toBeDefined();
  });

  it('asks for the password when none is held, when it is another account’s, and when a factor is due', async () => {
    start(['webauthn'], { credentials: null });
    await click('Use a passkey');
    expect(mocks.verifyStepUp).not.toHaveBeenCalled();
    expect(mocks.requestGrant).toHaveBeenCalledTimes(1);

    hooks.reset();
    hooks.setRerender(render);
    start(['webauthn']);
    mocks.verifyStepUp.mockRejectedValue(new ApiError(401, { error: 'invalid_credentials' }));
    mocks.createPasskey.mockRejectedValueOnce(new Error('try again'));
    await click('Use a passkey');
    expect(mocks.requestGrant).toHaveBeenCalledTimes(2);
    // The refused password is not sent a second time.
    await click('Use a passkey');
    expect(mocks.verifyStepUp).toHaveBeenCalledTimes(1);

    hooks.reset();
    hooks.setRerender(render);
    start(['webauthn']);
    mocks.verifyStepUp.mockClear();
    stepUpMethods = ['recovery'];
    await click('Use a passkey');
    expect(mocks.verifyStepUp).not.toHaveBeenCalled();
    expect(mocks.requestGrant).toHaveBeenCalledTimes(4);
  });

  it('pairs a phone for approvals only, and goes on once it has paired', async () => {
    start(['push']);
    const pairButton = find(tree, el => el.type === 'button' && /^Use .*Auth/.test(text(el.props.children as ReactNode)))!;
    (pairButton.props.onClick as () => void)();
    await settle();
    expect(went('/api/user/devices/pairing-token')[0]!.body).toEqual({ signOn: false });
    await vi.advanceTimersByTimeAsync(4000);
    expect(props.onReady).not.toHaveBeenCalled();
    devices = [{ id: 'd1', pushToken: 'set', isMfaApprover: true, createdAt: '', lastSeenAt: '' }];
    await vi.advanceTimersByTimeAsync(2000);
    expect(props.onReady).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(props.onReady).toHaveBeenCalledOnce();
  });

  it('says when a pairing code has run out and makes a new one', async () => {
    start(['push']);
    const pairButton = find(tree, el => el.type === 'button' && /^Use .*Auth/.test(text(el.props.children as ReactNode)))!;
    (pairButton.props.onClick as () => void)();
    await vi.advanceTimersByTimeAsync(92_000);
    expect(html()).toContain('This pairing code has expired');
    await vi.advanceTimersByTimeAsync(10_000);
    const looks = went('/api/user/devices').length;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(went('/api/user/devices')).toHaveLength(looks);
    await click('Show a new code');
    expect(went('/api/user/devices/pairing-token')).toHaveLength(2);
    expect(html()).not.toContain('has expired');
  });

  it('shows the recovery codes of a code app before it goes on', async () => {
    start(['totp']);
    await click('Use a code app');
    const input = find(tree, el => el.props.id === 'factor-code')!;
    (input.props.onChange as (e: unknown) => void)({ target: { value: '123456' } });
    await settle();
    const form = find(tree, el => el.type === 'form')!;
    (form.props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} });
    await settle();
    expect(went('/api/user/mfa/totp/enable')[0]!.body).toEqual({ secret: 'SECRET', code: '123456' });
    expect(html()).toContain('code-one');
    expect(props.onReady).not.toHaveBeenCalled();
    await click('I’ve saved them, continue');
    expect(props.onReady).toHaveBeenCalledOnce();
  });

  it('asks a hosted customer to type one saved code before it goes on', async () => {
    start(['totp']);
    props.user = { ...props.user, recoveryReadiness: 'codes' };
    render();
    const type = async (id: string, value: string) => {
      (find(tree, el => el.props.id === id)!.props.onChange as (e: unknown) => void)({ target: { value } });
      await settle();
    };
    const submit = async () => {
      (find(tree, el => el.type === 'form')!.props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} });
      await settle();
    };
    await click('Use a code app');
    await type('factor-code', '123456');
    await submit();
    expect(html()).toContain('code-one');
    expect(find(tree, el => el.props.id === 'saved-code')!.props.value).toBe('');
    expect(button('I’ve saved them, continue')).toBeUndefined();

    mocks.apiJson.mockRejectedValueOnce(new Error('not one of your codes'));
    await type('saved-code', 'wrong');
    await submit();
    expect(html()).toContain('not one of your codes');
    expect(html()).toContain('code-one');
    expect(props.onReady).not.toHaveBeenCalled();

    await type('saved-code', ' code-two ');
    await submit();
    expect(went('/api/user/recovery-codes/confirm')[0]!.body).toEqual({ code: 'code-two' });
    expect(props.onReady).toHaveBeenCalledOnce();
  });

  it('stays on the last step when the server is not reached, and tries again', async () => {
    const onReady = vi.fn(async () => false);
    start(['webauthn'], { onReady });
    await click('Use a passkey');
    expect(html()).toContain('The server could not be reached');
    onReady.mockResolvedValue(true);
    await click('Continue');
    expect(onReady).toHaveBeenCalledTimes(2);
    expect(html()).not.toContain('could not be reached');
    expect(went('/api/user/passkeys/register/finish')).toHaveLength(1);
  });

  it('sends somebody who already has a factor to sign in with it, and still lets a lost one be replaced', async () => {
    start(['webauthn'], {}, true);
    expect(html()).toContain('Confirm your second factor');
    expect(button('Use a passkey')).toBeDefined();
    await click('Sign in with it');
    expect(props.onReady).toHaveBeenCalledOnce();
  });

  it('can be put off only where the app says so', async () => {
    const onSkip = vi.fn();
    start(['webauthn'], { onSkip });
    await click('Not now');
    expect(onSkip).toHaveBeenCalledOnce();
  });
});
