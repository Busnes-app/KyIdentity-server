import 'fake-indexeddb/auto';
import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ListedTransfer } from '../keyringAPI';
import { fakeLocks } from '../fakeLocks';

const mocks = vi.hoisted(() => ({ loadRing: vi.fn(), findKeyringDevice: vi.fn() }));
vi.mock('../keyringAPI', async () => ({ ...await vi.importActual<object>('../keyringAPI'), loadRing: mocks.loadRing }));
vi.mock('../keyringDevice', () => ({ findKeyringDevice: mocks.findKeyringDevice }));

import { promptSeen, startPromptWatch, TransferDialog } from './TransferPrompt';
import { Modal } from './Modal';

const ring = {
  issuer: 'https://id.example.test', org_id: 'org', user_id: 'user-1', keyring_version: '26142ca4-a93c-4dc3-b314-dad35b7fb82f',
  wrappers: [{ id: 'd1', kind: 'device' }],
};
const listed = (id: string): ListedTransfer => ({ id, recipient_key: 'k', commit: 'c', signed_in_at: 1, expires_at: Date.now() / 1000 + 300 });

function find(node: ReactNode, match: (el: ReactElement<Record<string, unknown>>) => boolean): ReactElement<Record<string, unknown>>[] {
  if (Array.isArray(node)) return node.flatMap(n => find(n, match));
  if (!isValidElement<Record<string, unknown>>(node)) return [];
  return [...(match(node) ? [node] : []), ...find(node.props.children as ReactNode, match)];
}

describe('approval popup', () => {
  const calls: string[] = [];
  beforeEach(() => {
    calls.length = 0;
    vi.stubGlobal('document', { visibilityState: 'visible', addEventListener: vi.fn(), removeEventListener: vi.fn() });
    vi.stubGlobal('fetch', vi.fn(async (path: string, init?: RequestInit) => {
      calls.push(`${init?.method ?? 'GET'} ${path}`);
      const body = path === '/api/auth/csrf' ? { csrfToken: 'c' } : path.endsWith('/transfers') ? { transfers: [] } : {};
      return new Response(init?.method === 'DELETE' ? null : JSON.stringify(body), { status: init?.method === 'DELETE' ? 204 : 200 });
    }));
  });
  afterEach(() => { vi.unstubAllGlobals(); vi.clearAllMocks(); });

  it('polls on a trusted browser, never on an untrusted one', async () => {
    mocks.loadRing.mockResolvedValue(ring);
    mocks.findKeyringDevice.mockResolvedValue(undefined);
    const locks = fakeLocks();
    expect(await startPromptWatch('user-1', locks, vi.fn(), vi.fn())).toBeNull();
    expect(calls).toEqual([]);
    expect(locks.held.size).toBe(0);

    mocks.findKeyringDevice.mockResolvedValue({ id: 'd1', capability: 'cap' });
    const started = await startPromptWatch('user-1', locks, vi.fn(), vi.fn());
    expect(started).not.toBeNull();
    await vi.waitFor(() => expect(calls).toContain('GET /api/user/keyring/transfers'));
    const request = vi.mocked(fetch).mock.calls.find(c => c[0] === '/api/user/keyring/transfers')!;
    expect(new Headers(request[1]?.headers).get('X-Ky-Keyring-Device')).toBe('cap');
    started!.stop();

    // Another account's session, or no keyring yet: no polling either.
    expect(await startPromptWatch('user-2', locks, vi.fn(), vi.fn())).toBeNull();
    mocks.loadRing.mockResolvedValue({ ...ring, keyring_version: '' });
    expect(await startPromptWatch('user-1', locks, vi.fn(), vi.fn())).toBeNull();
  });

  it('badges every pending request and opens the dialog at most once per ten minutes', async () => {
    const scope = 'popup-' + crypto.randomUUID();
    const badge = vi.fn(), show = vi.fn();
    const first = listed(crypto.randomUUID());
    await promptSeen(scope, [first], badge, show);
    expect(show).toHaveBeenCalledWith([first]);
    const second = listed(crypto.randomUUID());
    await promptSeen(scope, [first, second], badge, show);
    expect(show).toHaveBeenCalledOnce();
    expect(badge).toHaveBeenLastCalledWith(2);
  });

  it('has equal Review and Deny buttons, neither focused, and never approves', () => {
    const onReview = vi.fn(), onDeny = vi.fn(), onClose = vi.fn();
    const tree = TransferDialog({ count: 1, onReview, onDeny, onClose });
    expect(tree.type).toBe(Modal);
    expect(tree.props.title).toBe('A new browser is asking to unlock your keyring.');
    const buttons = find(tree, el => el.type === 'button');
    expect(buttons.map(b => b.props.children)).toEqual(['Review', 'Not you? Deny']);
    expect(new Set(buttons.map(b => b.props.className)).size).toBe(1);
    expect(buttons.every(b => !b.props.autoFocus)).toBe(true);
    (buttons[0].props.onClick as () => void)();
    (buttons[1].props.onClick as () => void)();
    expect(onReview).toHaveBeenCalledOnce();
    expect(onDeny).toHaveBeenCalledOnce();
    // No nonce or approval request was sent by showing or answering it.
    expect(calls.filter(c => c.includes('/nonce') || c.includes('/approve'))).toEqual([]);
  });

  it('says Deny ends every request it shows when there are several', () => {
    const tree = TransferDialog({ count: 2, onReview: vi.fn(), onDeny: vi.fn(), onClose: vi.fn() });
    expect(tree.props.title).toBe('2 new browsers are asking to unlock your keyring.');
    expect(find(tree, el => el.type === 'button').map(b => b.props.children)).toEqual(['Review', 'Not you? Deny all 2']);
  });
});
