import type { ReactElement, ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { DeletedUser } from '../types';

const h = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
vi.mock('react', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react')>();
  return { ...actual, useState: h.useState, useRef: h.useRef, useEffect: h.useEffect, default: { ...actual, useState: h.useState, useRef: h.useRef, useEffect: h.useEffect } };
});
const { requestGrant, apiRequest } = vi.hoisted(() => ({
  requestGrant: vi.fn(async (_reason: string, _operation: string) => 'grant'),
  apiRequest: vi.fn(async (_path: string, _options?: unknown): Promise<unknown> => ({})),
}));
vi.mock('./StepUpPrompt', () => ({ useStepUp: () => ({ requestGrant, stepUpPrompt: null }), isCancelled: (e: unknown) => e === 'cancelled' }));
vi.mock('../api', async (importOriginal) => ({ ...await importOriginal<typeof import('../api')>(), apiRequest }));

import { DeletedUsers, deletionQuestion } from './DeletedUsers';
import { DEVICES_ERASE } from '../erasing';
import { ApiError } from '../api';
import { names } from '../brand';

const gone: DeletedUser = { id: 'g1', username: 'gone', displayName: 'Gone Person', email: 'gone@x.test', role: 'user', eraseAfter: '2027-01-23T12:00:00Z' };
type El = ReactElement<Record<string, unknown> & { children?: ReactNode }>;
const flat = (n: ReactNode): El[] => Array.isArray(n) ? n.flatMap(flat) : n && typeof n === 'object' && 'props' in n ? [n as El, ...flat((n as El).props.children)] : [];
const words = (n: ReactNode): string => Array.isArray(n) ? n.map(words).join('') : n && typeof n === 'object' && 'props' in n ? words((n as El).props.children) : n === null || n === undefined || typeof n === 'boolean' ? '' : String(n);
const changed = vi.fn();
const show = (users: DeletedUser[] = [gone], appsErase = true) => {
  h.beginRender();
  const out = (DeletedUsers as (p: object) => ReactNode)({ users, appsErase, onChanged: changed });
  h.commitEffects();
  return out;
};
const button = (n: ReactNode, name: string) => flat(n).find(e => e.type === 'button' && (e.props['aria-label'] ?? words(e)) === name)!;
const click = (n: ReactNode, name: string) => (button(n, name).props.onClick as () => unknown)();

describe('the deletion dialog', () => {
  it('names the day the data goes and what waits until then', () => {
    const text = deletionQuestion('gone', false, true, new Date(2026, 11, 24, 12));
    expect(text).toContain(`On ${new Date(2027, 0, 23, 12).toLocaleDateString(undefined, { dateStyle: 'long' })} the account is erased, and `);
    expect(text).toContain('Access ends now.');
    expect(text).toContain('You can undo this for 30 days');
    expect(text).toContain(DEVICES_ERASE);
    expect(text).toContain(`Links to files in ${names.drive} that this person gave out stop working now for good.`);
    for (const app of [names.mail, names.notes, names.drive, names.calendar, names.chat, names.vault]) expect(text).toContain(app);
    expect(text).toContain('nobody can take over what only this person manages');
  });
  it('promises no erasure in the apps of a self-hosted server', () => {
    const text = deletionQuestion('gone', false, false);
    expect(text).toContain(`${names.drive} deletes this person's files and ${names.calendar} their personal calendars. ${names.mail}, ${names.notes} and ${names.chat} keep their data`);
    expect(text).toContain('You can undo this for 30 days');
  });
  it('says that an invitation is gone at once', () => {
    expect(deletionQuestion('new', true, true)).toContain('erased at once');
    expect(deletionQuestion('new', true, true)).not.toContain('restore');
  });
});

describe('the deleted accounts', () => {
  beforeEach(() => { h.reset(); vi.clearAllMocks(); vi.stubGlobal('alert', vi.fn()); requestGrant.mockResolvedValue('grant'); apiRequest.mockResolvedValue({}); });
  afterEach(() => vi.unstubAllGlobals());

  it('are listed with the date', () => {
    expect(words(show())).toContain('2027-01-23T12:00:00.000Z');
    expect(words(show([]))).toContain('No deleted accounts match.');
  });

  it('come back with a grant for exactly that, and the page says what does not', async () => {
    await click(show(), 'Restore gone');
    expect(requestGrant).toHaveBeenCalledWith(expect.any(String), 'POST /api/admin/users/g1/restore');
    expect(apiRequest).toHaveBeenCalledWith('/api/admin/users/g1/restore', { method: 'POST', stepUpToken: 'grant' });
    expect(changed).toHaveBeenCalledOnce();
    expect(alert).toHaveBeenCalledWith(expect.stringMatching(/sign in again.*links to files in .* again.*only on their phone is gone/));
  });

  it('say why one could not come back, and nothing when the prompt was closed', async () => {
    apiRequest.mockRejectedValueOnce(new ApiError(409, { error: 'seat_limit', error_description: 'The org has no free seat' }));
    await click(show(), 'Restore gone');
    expect(alert).toHaveBeenCalledWith('The org has no free seat');
    requestGrant.mockRejectedValueOnce('cancelled');
    await click(show(), 'Restore gone');
    expect(alert).toHaveBeenCalledOnce();
    expect(changed).not.toHaveBeenCalled();
  });

  it('are erased only after their name is typed', async () => {
    click(show(), 'Erase gone now');
    const dialog = show();
    expect(words(dialog)).toContain("erase this person's data. This can't be undone.");
    expect(words(show([gone], false))).toContain('Now the account is erased.');
    expect(button(dialog, 'Erase now').props.disabled).toBe(true);
    const type = (value: string) => (flat(show()).find(e => e.type === 'input')!.props.onChange as (e: unknown) => void)({ target: { value } });
    type('gon');
    expect(button(show(), 'Erase now').props.disabled).toBe(true);
    type('Gone ');
    const ready = show();
    expect(button(ready, 'Erase now').props.disabled).toBe(false);
    apiRequest.mockRejectedValueOnce(new ApiError(500, { error: 'internal_error', error_description: 'No' }));
    const submit = (n: ReactNode) => (flat(n).find(e => e.type === 'form')!.props.onSubmit as (e: unknown) => Promise<void>)({ preventDefault: () => {} });
    await submit(ready);
    expect(words(show())).toContain('No');
    expect(changed).not.toHaveBeenCalled();
    await submit(show());
    expect(requestGrant).toHaveBeenLastCalledWith(expect.any(String), 'POST /api/admin/users/g1/erase');
    expect(apiRequest).toHaveBeenLastCalledWith('/api/admin/users/g1/erase', { method: 'POST', body: JSON.stringify({ confirm: 'Gone ' }), stepUpToken: 'grant' });
    expect(changed).toHaveBeenCalledOnce();
    expect(flat(show()).some(e => e.type === 'form')).toBe(false);
  });
});
