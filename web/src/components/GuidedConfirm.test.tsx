import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '../api';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const guided = vi.hoisted(() => ({ assertBegin: vi.fn(), assertFinish: vi.fn(), kyauthChallenge: vi.fn(), kyauthFinish: vi.fn() }));

vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
  useContext: () => () => {},
}));
vi.mock('../guidedAPI', async () => ({ ...await vi.importActual<typeof import('../guidedAPI')>('../guidedAPI'), guided }));
vi.mock('../webauthn', async () => ({
  ...await vi.importActual<typeof import('../webauthn')>('../webauthn'),
  getPasskeyAssertion: async (options: unknown, _signal: unknown, verification: string) => ({ options, verification }),
}));

import { ConfirmStep } from './GuidedOnboarding';

function button(node: ReactNode): ReactElement<Record<string, unknown>> | undefined {
  if (Array.isArray(node)) return node.map(button).find(Boolean);
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  return node.type === 'button' ? node : button(node.props.children as ReactNode);
}

let tree: ReactNode;
const done = vi.fn();
const html = () => renderToStaticMarkup(tree);

function open(factor: 'passkey' | 'kyauth') {
  const render = () => {
    hooks.beginRender();
    tree = ConfirmStep({ factor, onDone: done });
    hooks.commitEffects();
  };
  hooks.setRerender(render);
  render();
}
async function press() {
  (button(tree)!.props.onClick as () => void)();
  await vi.advanceTimersByTimeAsync(0);
}

describe('coming back to a set-up whose factor exists', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    hooks.reset();
    done.mockReset();
    for (const call of Object.values(guided)) call.mockReset();
  });
  afterEach(() => vi.useRealTimers());

  it('goes on after the passkey verified its user', async () => {
    guided.assertBegin.mockResolvedValue('options');
    guided.assertFinish.mockResolvedValue(false);
    open('passkey');
    expect(html()).toContain('Use the passkey you already set up.');
    await press();
    expect(guided.assertFinish).toHaveBeenCalledWith({ options: 'options', verification: 'required' });
    expect(done).toHaveBeenCalledWith(false);
  });

  it('shows the number, waits for the phone and goes on', async () => {
    guided.kyauthChallenge.mockResolvedValue({ id: 'c1', digits: '42' });
    guided.kyauthFinish.mockRejectedValueOnce(new ApiError(400, { error: 'proof_rejected' })).mockResolvedValue(false);
    open('kyauth');
    await press();
    expect(html()).toContain('<b>42</b>');
    expect(done).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(2000);
    expect(guided.kyauthFinish).toHaveBeenLastCalledWith('c1');
    expect(done).toHaveBeenCalledWith(false);
  });

  it('keeps the step and says so when the request was refused', async () => {
    guided.kyauthChallenge.mockRejectedValue(new ApiError(429, { error: 'rate_limited' }));
    open('kyauth');
    await press();
    expect(html()).toContain('role="alert"');
    expect(html()).toContain('Send a request');
  });
});
