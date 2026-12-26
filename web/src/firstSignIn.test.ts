import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { User } from './types';

const hooks = await vi.hoisted(async () => (await import('./hookHarness')).hookHarness());
const logout = vi.hoisted(() => vi.fn());
vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState,
  useRef: hooks.useRef,
  useEffect: hooks.useEffect,
}));
vi.mock('./api', async () => ({ ...await vi.importActual<typeof import('./api')>('./api'), logout }));

import { HOLD_MS, useFirstSignIn } from './firstSignIn';

const typed = { username: 'mia', password: 'the typed password' };
const account = (over: Partial<NonNullable<User['enrollment']>> | null) => ({
  id: 'u1', username: 'mia',
  enrollment: over && { required: true, enrolled: false, restricted: true, allowedMethods: ['webauthn'], ...over },
}) as unknown as User;

let first: ReturnType<typeof useFirstSignIn>;
const render = () => { hooks.beginRender(); first = useFirstSignIn(); hooks.commitEffects(); };
const settle = () => vi.advanceTimersByTimeAsync(0);

beforeEach(() => {
  vi.useFakeTimers();
  hooks.reset();
  hooks.setRerender(render);
  logout.mockReset().mockResolvedValue(true);
  render();
});
afterEach(() => { hooks.reset(); vi.useRealTimers(); });

describe('useFirstSignIn', () => {
  it('carries the password from the activation through the set-up to the next sign-in', async () => {
    first.activated(typed);
    await settle();
    expect(first.initial).toEqual(typed);

    first.signedIn(account({}), typed);
    await settle();
    expect(first.initial).toBeUndefined();
    expect(first.held).toEqual(typed);

    expect(await first.restart(account({}))).toBe(true);
    await settle();
    expect(logout).toHaveBeenCalledOnce();
    expect(first.initial).toEqual(typed);
    expect(first.held).toBeNull();

    // The sign-in with the factor keeps nothing.
    first.signedIn(account({ enrolled: true, restricted: false }), typed);
    await settle();
    expect(JSON.stringify(hooks.state())).not.toContain(typed.password);
  });

  it('keeps nothing of an ordinary sign-in', async () => {
    first.signedIn(account(null), typed);
    await settle();
    expect(first.held).toBeNull();
    first.signedIn(account({ restricted: false }), typed);
    await settle();
    expect(first.held).toBeNull();
    expect(first.offer).toBe(false);
  });

  it('drops the password after ten minutes; the next sign-in then only has the name', async () => {
    first.signedIn(account({}), typed);
    await settle();
    await vi.advanceTimersByTimeAsync(HOLD_MS - 1);
    expect(first.held).toEqual(typed);
    await vi.advanceTimersByTimeAsync(1);
    expect(first.held).toBeNull();
    await first.restart(account({}));
    await settle();
    expect(first.initial).toEqual({ username: 'mia', password: '' });
  });

  it('does not use the password when its time ran out during an open passkey prompt', async () => {
    first.signedIn(account({}), typed);
    await settle();
    // The prompt opened on this render and calls its restart when it ends.
    const opened = first;
    await vi.advanceTimersByTimeAsync(HOLD_MS);
    expect(opened.held).toEqual(typed);
    expect(await opened.restart(account({}))).toBe(true);
    await settle();
    expect(first.initial).toEqual({ username: 'mia', password: '' });
    expect(JSON.stringify(hooks.state())).not.toContain(typed.password);
  });

  it('drops the filled-in password of a sign-in left standing for ten minutes', async () => {
    first.activated(typed);
    await settle();
    await vi.advanceTimersByTimeAsync(HOLD_MS - 1);
    expect(first.initial).toEqual(typed);
    await vi.advanceTimersByTimeAsync(1);
    expect(first.initial).toEqual({ username: 'mia', password: '' });
  });

  it('forgets at any other end of the session', async () => {
    first.signedIn(account({}), typed);
    await settle();
    first.forget();
    await settle();
    expect(JSON.stringify(hooks.state())).not.toContain(typed.password);
  });

  it('does not sign in again when the session was already ended elsewhere', async () => {
    first.signedIn(account({}), typed);
    await settle();
    // The 401 of that sign-out arrives while this page is ending the session itself.
    logout.mockImplementation(async () => { first.forget(); return true; });
    await first.restart(account({}));
    await settle();
    expect(first.initial).toEqual({ username: 'mia', password: '' });
  });

  it('keeps everything for another try when the server is not reached', async () => {
    first.signedIn(account({}), typed);
    await settle();
    logout.mockResolvedValue(false);
    expect(await first.restart(account({}))).toBe(false);
    await settle();
    expect(first.held).toEqual(typed);
    expect(first.initial).toBeUndefined();
  });

  it('offers the step after an activation while a deadline still allows waiting, and only then', async () => {
    const waits = account({ restricted: false });
    first.activated(typed);
    await settle();
    first.signedIn(waits, typed);
    await settle();
    expect(first.offer).toBe(true);
    expect(first.held).toEqual(typed);

    first.forget();
    await settle();
    first.signedIn(waits, typed);
    await settle();
    expect(first.offer).toBe(false);
  });
});
