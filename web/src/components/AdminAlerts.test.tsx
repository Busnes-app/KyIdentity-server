import type { ReactElement, ReactNode } from 'react';
import { isValidElement } from 'react';
import { beforeEach, expect, it, vi } from 'vitest';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const { apiRequest, apiJson } = vi.hoisted(() => ({ apiRequest: vi.fn(), apiJson: vi.fn() }));

vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
}));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), apiRequest, apiJson }));
vi.mock('./StepUpPrompt', () => ({ isCancelled: () => false, useStepUp: () => ({ requestGrant: async () => 'grant', stepUpPrompt: null }) }));
vi.mock('./DirectoryPage', () => ({ pageSize: 50, Pager: () => null, useDirectoryPage: () => ({ page: null, error: null, reload: () => {} }) }));

import { AdminAlerts } from './AdminAlerts';

type Element = ReactElement<Record<string, unknown>>;

function find(node: ReactNode, type: string): Element | undefined {
  if (Array.isArray(node)) return node.map(n => find(n as ReactNode, type)).find(Boolean);
  if (!isValidElement(node)) return undefined;
  const el = node as Element;
  return el.type === type ? el : find(el.props.children as ReactNode, type);
}

const render = (onSaved: () => void) => {
  hooks.beginRender();
  const tree = AdminAlerts({ access: { admin: true } as never, onSaved });
  hooks.commitEffects();
  return tree;
};

beforeEach(() => {
  hooks.reset();
  apiJson.mockResolvedValue({ loginFailureThreshold: 10, loginFailureWindowSeconds: 600, loginSprayAccounts: 20, loginSprayWindowSeconds: 600, recipients: [] });
});

// The notice that nobody is mailed comes with the account, so it is read again after a save.
it.each([[true, 1], [false, 0]])('reads the account again only after settings were saved (%s)', async (saved, times) => {
  if (saved) apiRequest.mockResolvedValue(undefined);
  else apiRequest.mockRejectedValue(new Error('refused'));
  const onSaved = vi.fn();
  render(onSaved);
  await vi.waitFor(() => expect(apiJson).toHaveBeenCalled());
  await Promise.resolve();
  const form = find(render(onSaved), 'form');
  await (form?.props.onSubmit as (e: unknown) => Promise<void>)({ preventDefault: () => {} });
  expect(onSaved).toHaveBeenCalledTimes(times);
});
