import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const { apiJson, apiRequest, requestGrant, cancelStepUp } = vi.hoisted(() => ({ apiJson: vi.fn(), apiRequest: vi.fn(), requestGrant: vi.fn(), cancelStepUp: vi.fn() }));

vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
}));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiJson, apiRequest }));
vi.mock('../stepUp', async () => ({ ...await vi.importActual<typeof import('../stepUp')>('../stepUp'), cancelStepUp }));
vi.mock('./StepUpPrompt', async () => ({
  ...await vi.importActual<typeof import('./StepUpPrompt')>('./StepUpPrompt'),
  useStepUp: () => ({ requestGrant, stepUpPrompt: null }),
}));

import { EraseAccount } from './EraseAccount';
import { Settings } from './Settings';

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

describe('the "Delete everything" dialog', () => {
  let tree: ReactNode;
  let answers: (() => unknown)[];
  const settle = () => new Promise(resolve => setTimeout(resolve, 0));
  const scope = (address: string, otherMembers = 0) => () => ({ holder: true, otherMembers, address });
  const render = () => { hooks.beginRender(); tree = (EraseAccount as () => ReactNode)(); hooks.commitEffects(); };
  const input = () => find(tree, el => el.props.id === 'erase-address');
  const submit = () => find(tree, el => el.props.type === 'submit')!;
  const shown = () => find(tree, el => el.type === 'strong')!.props.children;
  const alert = () => find(tree, el => el.props.role === 'alert')?.props.children;
  const open = async () => { (find(tree, el => el.props.className === 'secondary-btn sm danger')!.props.onClick as () => void)(); await settle(); };
  const type = async (value: string) => { (input()!.props.onChange as (e: unknown) => void)({ target: { value } }); await settle(); };
  const send = async () => { void (find(tree, el => el.type === 'form')!.props.onSubmit as (e: unknown) => unknown)({ preventDefault: () => {} }); await settle(); };

  beforeEach(async () => {
    hooks.reset();
    answers = [scope('old@mail.example')];
    apiJson.mockReset().mockImplementation(async (path: string) => path === '/api/user/erase' ? await answers.shift()!() : { applications: [] });
    apiRequest.mockReset();
    requestGrant.mockReset().mockResolvedValue('the-grant');
    cancelStepUp.mockReset().mockResolvedValue(undefined);
    hooks.setRerender(render);
    render();
    await settle();
  });
  afterEach(() => hooks.reset());

  it('asks the server again when it opens, and takes nothing before the answer', async () => {
    let answer: (v: unknown) => void = () => {};
    answers = [() => new Promise(resolve => { answer = resolve; })];
    await open();
    await type('old@mail.example');
    expect(submit().props.disabled).toBe(true);
    answer(scope('new@mail.example', 2)());
    await settle();
    expect(shown()).toBe('new@mail.example');
    expect(submit().props.disabled).toBe(true);
    await type('new@mail.example');
    expect(submit().props.disabled).toBe(false);
  });

  it('takes nothing while the server cannot say what is deleted', async () => {
    answers = [() => { throw new ApiError(500, { error: 'internal_error' }); }];
    await open();
    await type('old@mail.example');
    expect(submit().props.disabled).toBe(true);
    expect(alert()).toContain('Could not check');
  });

  it('goes away when the account may no longer delete everything', async () => {
    answers = [() => { throw new ApiError(404, { error: 'not_found' }); }];
    await open();
    expect(tree).toBeNull();
  });

  it('sends the address without outer spaces and keeps a used grant', async () => {
    answers = [scope('old@mail.example')];
    await open();
    await type('  old@mail.example ');
    await send();
    expect(JSON.parse(apiRequest.mock.calls[0][1].body)).toEqual({ address: 'old@mail.example' });
    expect(apiRequest.mock.calls[0][1].stepUpToken).toBe('the-grant');
    expect(cancelStepUp).not.toHaveBeenCalled();
  });

  it('shows the new address after a mismatch, empties the field and gives the grant back', async () => {
    answers = [scope('old@mail.example'), scope('new@mail.example')];
    apiRequest.mockRejectedValue(new ApiError(400, { error: 'address_mismatch', error_description: 'Type your address exactly as shown' }));
    await open();
    await type('old@mail.example');
    await send();
    expect(shown()).toBe('new@mail.example');
    expect(input()!.props.value).toBe('');
    expect(alert()).toBe('Type your address exactly as shown');
    expect(cancelStepUp.mock.calls).toEqual([['the-grant']]);
  });

  it('gives the grant back after any failed deletion, and has none to give back after "Cancel"', async () => {
    answers = [scope('old@mail.example')];
    apiRequest.mockRejectedValue(new TypeError('Failed to fetch'));
    await open();
    await type('old@mail.example');
    await send();
    expect(cancelStepUp.mock.calls).toEqual([['the-grant']]);
    expect(input()!.props.value).toBe('old@mail.example');
    requestGrant.mockRejectedValue(new Error('cancelled'));
    await send();
    expect(cancelStepUp).toHaveBeenCalledTimes(1);
    expect(alert()).toBeUndefined();
  });

  it('starts afresh for another account', () => {
    const page = (id: string) => find(Settings({ section: 'account', user: { id, role: 'user' } as never, onUserUpdate: () => {} }) as ReactNode, el => el.type === EraseAccount);
    expect(page('u1')!.key).toBe('u1');
    expect(page('u2')!.key).toBe('u2');
  });
});
