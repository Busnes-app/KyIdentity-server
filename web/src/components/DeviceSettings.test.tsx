import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { User } from '../types';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const mocks = vi.hoisted(() => ({ apiJson: vi.fn(), requestGrant: vi.fn() }));
vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
  useCallback: (fn: unknown) => fn,
}));
vi.mock('./StepUpPrompt', () => ({ useStepUp: () => ({ requestGrant: mocks.requestGrant, stepUpPrompt: null }), isCancelled: () => false }));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiJson: mocks.apiJson }));

import { DeviceSettings } from './DeviceSettings';

type Element = ReactElement<Record<string, unknown>>;
const kids = (el: Element) => el.props.children as ReactNode;
const text = (node: ReactNode): string => Array.isArray(node) ? node.map(text).join('')
  : isValidElement<Record<string, unknown>>(node) ? text(kids(node))
  : typeof node === 'string' ? node : '';
function find(node: ReactNode, match: (el: Element) => boolean): Element | undefined {
  if (Array.isArray(node)) {
    for (const child of node) { const found = find(child, match); if (found) return found; }
    return undefined;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  return match(node) ? node : find(kids(node), match);
}

let tree: ReactNode;
let updated: ReturnType<typeof vi.fn<() => void>>;
const settle = () => new Promise(resolve => setTimeout(resolve, 0));
const button = (label: string) => find(tree, el => el.type === 'button' && text(kids(el)) === label);
const byId = (id: string) => find(tree, el => el.props.id === id);
const open = async (recoveryReadiness: User['recoveryReadiness']) => {
  const user = { id: 'u1', username: 'mia', mfaMethods: ['webauthn'], recoveryReadiness } as User;
  const render = () => { hooks.beginRender(); tree = DeviceSettings({ user, onUserUpdate: updated, section: 'account' }) as ReactNode; hooks.commitEffects(); };
  hooks.setRerender(render);
  render();
  await settle();
};

beforeEach(() => {
  hooks.reset();
  updated = vi.fn<() => void>();
  mocks.apiJson.mockReset().mockImplementation((path: string) =>
    path === '/api/user/recovery-codes/confirm' ? Promise.resolve(true) : Promise.reject(new Error('offline')));
});
afterEach(() => hooks.reset());

it('confirms codes the person saved earlier, without replacing them', async () => {
  await open('codes');
  (button('Confirm saved codes')!.props.onClick as () => void)();
  await settle();
  expect(button('Copy all')).toBeUndefined();
  (byId('saved-code')!.props.onChange as (e: unknown) => void)({ target: { value: ' abcd-efgh ' } });
  await settle();
  (byId('saved-codes')!.props.onSubmit as (e: unknown) => void)({ preventDefault() {} });
  await settle();
  const [path, , init] = mocks.apiJson.mock.calls.at(-1)! as [string, unknown, RequestInit];
  expect([path, init.method, init.body]).toEqual(['/api/user/recovery-codes/confirm', 'POST', '{"code":"abcd-efgh"}']);
  expect(mocks.requestGrant).not.toHaveBeenCalled();
  expect(byId('saved-codes')).toBeUndefined();
  expect(updated).toHaveBeenCalledOnce();
});

it('offers it only while the codes are what is missing', async () => {
  await open('ready');
  expect(button('Confirm saved codes')).toBeUndefined();
  hooks.reset();
  await open(undefined);
  expect(button('Confirm saved codes')).toBeUndefined();
});
