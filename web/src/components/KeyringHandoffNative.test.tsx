import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { KeyringHandoffDetails } from '../keyringAPI';

// Minimal hook harness so Vitest (Node environment, no jsdom) executes the real KeyringHandoff
// component body, including useState, useRef, useEffect cleanups, and fake timers.
type EffectRecord = { deps: unknown[] | undefined; cleanup?: () => void };
const hooks = vi.hoisted(() => {
  let states: unknown[] = [];
  let refs: { current: unknown }[] = [];
  let effects: (EffectRecord | undefined)[] = [];
  let pendingEffects: { idx: number; fn: () => void | (() => void); deps: unknown[] | undefined }[] = [];
  let stateCursor = 0;
  let refCursor = 0;
  let effectCursor = 0;
  let rerender: (() => void) | null = null;
  let scheduled = false;

  const depsChanged = (prev: unknown[] | undefined, next: unknown[] | undefined) => {
    if (!prev || !next || prev.length !== next.length) return true;
    return next.some((v, i) => !Object.is(v, prev[i]));
  };

  return {
    reset() {
      for (const e of effects) e?.cleanup?.();
      states = [];
      refs = [];
      effects = [];
      pendingEffects = [];
      stateCursor = 0;
      refCursor = 0;
      effectCursor = 0;
      rerender = null;
      scheduled = false;
    },
    setRerender(fn: () => void) {
      rerender = fn;
    },
    beginRender() {
      stateCursor = 0;
      refCursor = 0;
      effectCursor = 0;
      pendingEffects = [];
    },
    commitEffects() {
      const toRun = pendingEffects;
      pendingEffects = [];
      for (const eff of toRun) {
        effects[eff.idx]?.cleanup?.();
        const cleanup = eff.fn();
        effects[eff.idx] = { deps: eff.deps, cleanup: typeof cleanup === 'function' ? cleanup : undefined };
      }
    },
    useState<T>(initial: T | (() => T)): [T, (next: T | ((prev: T) => T)) => void] {
      const idx = stateCursor++;
      if (!(idx in states)) {
        states[idx] = typeof initial === 'function' ? (initial as () => T)() : initial;
      }
      const setState = (next: T | ((prev: T) => T)) => {
        const prev = states[idx] as T;
        const resolved = typeof next === 'function' ? (next as (p: T) => T)(prev) : next;
        if (Object.is(prev, resolved)) return;
        states[idx] = resolved;
        if (!scheduled && rerender) {
          scheduled = true;
          queueMicrotask(() => {
            scheduled = false;
            rerender?.();
          });
        }
      };
      return [states[idx] as T, setState];
    },
    useRef<T>(initial: T): { current: T } {
      const idx = refCursor++;
      if (!(idx in refs)) refs[idx] = { current: initial };
      return refs[idx] as { current: T };
    },
    useEffect(fn: () => void | (() => void), deps?: unknown[]) {
      const idx = effectCursor++;
      const prev = effects[idx];
      if (!prev || depsChanged(prev.deps, deps)) {
        pendingEffects.push({ idx, fn, deps });
      }
    },
  };
});

const mocks = vi.hoisted(() => ({
  loadHandoff: vi.fn(),
  fetchWrapper: vi.fn(),
  completeHandoff: vi.fn(),
  cancelHandoff: vi.fn(),
  provisionApp: vi.fn(),
  findKeyringDevice: vi.fn(),
  forgetKeyringDevice: vi.fn(),
  keyringPRFAvailable: vi.fn(),
  unwrapRoot: vi.fn(),
  unwrapAppKey: vi.fn(),
  sealHandoffKey: vi.fn(),
}));

vi.mock('react', async () => {
  const actual = await vi.importActual<typeof import('react')>('react');
  return {
    ...actual,
    useState: hooks.useState,
    useRef: hooks.useRef,
    useEffect: hooks.useEffect,
  };
});

vi.mock('./AuthFrame', () => ({
  AuthFrame: ({ children }: { children?: ReactNode }) => children,
}));

vi.mock('./StepUpPrompt', () => ({
  isCancelled: () => false,
  useStepUp: () => ({ stepUpPrompt: null, requestGrant: vi.fn() }),
}));

vi.mock('../keyringDevice', () => ({
  createKeyringDevice: vi.fn(),
  findKeyringDevice: mocks.findKeyringDevice,
  forgetKeyringDevice: mocks.forgetKeyringDevice,
}));

vi.mock('../keyringPRF', () => ({
  getKeyringPasskey: vi.fn(),
  keyringPRFAvailable: mocks.keyringPRFAvailable,
}));

vi.mock('../keyringCrypto', async () => {
  const actual = await vi.importActual<typeof import('../keyringCrypto')>('../keyringCrypto');
  return {
    ...actual,
    unwrapRoot: mocks.unwrapRoot,
    unwrapAppKey: mocks.unwrapAppKey,
    sealHandoffKey: mocks.sealHandoffKey,
  };
});

vi.mock('../keyringAPI', async () => {
  const actual = await vi.importActual<typeof import('../keyringAPI')>('../keyringAPI');
  return {
    ...actual,
    loadHandoff: mocks.loadHandoff,
    fetchWrapper: mocks.fetchWrapper,
    completeHandoff: mocks.completeHandoff,
    cancelHandoff: mocks.cancelHandoff,
    provisionApp: mocks.provisionApp,
  };
});

import { KeyringHandoff } from './KeyringHandoff';

const testUser: Parameters<typeof KeyringHandoff>[0]['user'] = {
  id: 'usr-1',
  username: 'alice',
  displayName: 'Alice',
  email: 'alice@krotri.app',
  role: 'user',
};

function makeDetails(overrides: Partial<KeyringHandoffDetails> = {}): KeyringHandoffDetails {
  return {
    issuer: 'https://id.krotri.app',
    org_id: '00000000-0000-4000-8000-000000000001',
    user_id: 'usr-1',
    keyring_version: '26142ca4-a93c-4dc3-b314-dad35b7fb82f',
    client_id: 'kymessages',
    app_name: 'Krotri Chat',
    redirect_uri: 'https://chat.krotri.app/auth/android/callback',
    state: 'st-1',
    keyring_pk: 'A'.repeat(1622),
    nonce: 'n-1',
    wrappers: [{ kind: 'device', id: '26142ca4-a93c-4dc3-b314-dad35b7fb820' }],
    app_key: { key_version: 1, sealed: 'B'.repeat(80) },
    native_callback: true,
    expires_in_ms: 600_000,
    ...overrides,
  };
}

function findElement(node: ReactNode, match: (el: ReactElement<Record<string, unknown>>) => boolean): ReactElement<Record<string, unknown>> | undefined {
  if (Array.isArray(node)) {
    for (const child of node) {
      const found = findElement(child, match);
      if (found) return found;
    }
    return undefined;
  }
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  if (match(node)) return node;
  // Expand function subcomponents (AuthFrame, NativeReady, NativeFallback, HandoffRecovery)
  if (typeof node.type === 'function') {
    const rendered = (node.type as (p: Record<string, unknown>) => ReactNode)(node.props);
    return findElement(rendered, match);
  }
  return findElement(node.props.children as ReactNode, match);
}

function mountHandoff() {
  let latest: ReactNode = null;
  const renderNow = () => {
    hooks.beginRender();
    latest = KeyringHandoff({ user: testUser });
    hooks.commitEffects();
  };
  hooks.setRerender(renderNow);
  renderNow();
  return {
    tree: () => latest,
    html: () => renderToStaticMarkup(latest),
    unmount: () => hooks.reset(),
  };
}

async function flushMicrotasks(rounds = 24) {
  for (let i = 0; i < rounds; i++) {
    await Promise.resolve();
  }
}

describe('KeyringHandoff native tap-to-continue component flow (0b)', () => {
  let replaceSpy: ReturnType<typeof vi.fn>;

  beforeEach(() => {
    hooks.reset();
    vi.clearAllMocks();
    replaceSpy = vi.fn();
    vi.stubGlobal('window', {
      location: { search: '?interaction=ix-native', replace: replaceSpy },
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
      print: vi.fn(),
    });
    mocks.keyringPRFAvailable.mockResolvedValue(false);
    mocks.findKeyringDevice.mockResolvedValue({
      id: '26142ca4-a93c-4dc3-b314-dad35b7fb820',
      capability: 'dev-cap',
      secret: {} as CryptoKey,
    });
    mocks.fetchWrapper.mockResolvedValue('C'.repeat(80));
    mocks.unwrapRoot.mockImplementation(async () => new Uint8Array(32).fill(0x11));
    mocks.unwrapAppKey.mockImplementation(async () => new Uint8Array(32).fill(0x5a));
    mocks.sealHandoffKey.mockResolvedValue({ sealed: 'sealed-kh-payload', sender_key: 'xwing:1' });
    mocks.completeHandoff.mockResolvedValue({
      redirect_uri: 'https://chat.krotri.app/auth/android/callback',
      code: 'code-fresh-1',
      state: 'st-1',
    });
  });

  afterEach(() => {
    hooks.reset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('native_callback=true shows ready_native, defers completeHandoff until tap, then mints and navigates once', async () => {
    mocks.loadHandoff.mockResolvedValue(makeDetails({ native_callback: true }));
    const mounted = mountHandoff();
    await flushMicrotasks();

    const beforeTapHtml = mounted.html();
    expect(beforeTapHtml).toContain('Continue to Krotri Chat');
    expect(beforeTapHtml).toContain('Your encryption key is unlocked.');
    expect(mocks.completeHandoff).not.toHaveBeenCalled();
    expect(mocks.sealHandoffKey).not.toHaveBeenCalled();
    expect(replaceSpy).not.toHaveBeenCalled();

    const continueBtn = findElement(
      mounted.tree(),
      el => el.type === 'button' && el.props.children === 'Continue to Krotri Chat',
    );
    expect(continueBtn).toBeDefined();
    (continueBtn!.props.onClick as () => void)();
    await flushMicrotasks();

    expect(mocks.completeHandoff).toHaveBeenCalledTimes(1);
    expect(mocks.completeHandoff).toHaveBeenCalledWith('ix-native', 'dev-cap');
    expect(mocks.sealHandoffKey).toHaveBeenCalledTimes(1);
    expect(replaceSpy).toHaveBeenCalledTimes(1);
    const target = replaceSpy.mock.calls[0][0] as string;
    const parsed = new URL(target);
    expect(parsed.origin + parsed.pathname).toBe('https://chat.krotri.app/auth/android/callback');
    expect(parsed.searchParams.get('code')).toBe('code-fresh-1');
    expect(parsed.searchParams.get('state')).toBe('st-1');
    expect(parsed.hash).toContain('kh=sealed-kh-payload');

    const afterTapHtml = mounted.html();
    expect(afterTapHtml).toContain('did not open automatically');
    expect(afterTapHtml).toContain('55s');
    expect(afterTapHtml).toContain('Open Krotri Chat');
  });

  it('native_callback=false completes and calls location.replace immediately without ready_native or fallback', async () => {
    mocks.loadHandoff.mockResolvedValue(makeDetails({
      native_callback: false,
      redirect_uri: 'https://chat.krotri.app/api/sso/kyidentity/callback',
    }));
    mocks.completeHandoff.mockResolvedValue({
      redirect_uri: 'https://chat.krotri.app/api/sso/kyidentity/callback',
      code: 'web-code-1',
      state: 'st-1',
    });

    const mounted = mountHandoff();
    await flushMicrotasks();

    expect(mocks.completeHandoff).toHaveBeenCalledTimes(1);
    expect(replaceSpy).toHaveBeenCalledTimes(1);
    const target = replaceSpy.mock.calls[0][0] as string;
    expect(target).toContain('https://chat.krotri.app/api/sso/kyidentity/callback?code=web-code-1');
    expect(mounted.html()).not.toContain('did not open automatically');
  });

  it('55s fallback counts down and transitions to expired timeout under fake timers', async () => {
    vi.useFakeTimers();
    vi.stubGlobal('window', {
      location: { search: '?interaction=ix-native', replace: replaceSpy },
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
      print: vi.fn(),
    });
    mocks.loadHandoff.mockResolvedValue(makeDetails({ native_callback: true }));

    const mounted = mountHandoff();
    await flushMicrotasks();

    const continueBtn = findElement(
      mounted.tree(),
      el => el.type === 'button' && el.props.children === 'Continue to Krotri Chat',
    );
    (continueBtn!.props.onClick as () => void)();
    await flushMicrotasks();

    expect(mounted.html()).toContain('within 55s.');
    expect(mounted.html()).toContain('href="https://chat.krotri.app/auth/android/callback');

    vi.advanceTimersByTime(30_000);
    await flushMicrotasks();
    expect(mounted.html()).toContain('within 25s.');
    expect(mounted.html()).toContain('href="https://chat.krotri.app/auth/android/callback');

    vi.advanceTimersByTime(25_000);
    await flushMicrotasks();
    const expiredHtml = mounted.html();
    expect(expiredHtml).toContain('Sign-in timed out.');
    expect(expiredHtml).not.toContain('href=');
  });

  it('wipes the held native subkey and switches to restart at the interaction deadline', async () => {
    vi.useFakeTimers();
    vi.stubGlobal('window', {
      location: { search: '?interaction=ix-native', replace: replaceSpy },
      setInterval: globalThis.setInterval.bind(globalThis),
      clearInterval: globalThis.clearInterval.bind(globalThis),
      setTimeout: globalThis.setTimeout.bind(globalThis),
      clearTimeout: globalThis.clearTimeout.bind(globalThis),
      print: vi.fn(),
    });
    mocks.loadHandoff.mockResolvedValue(makeDetails({ native_callback: true, expires_in_ms: 120_000 }));

    const mounted = mountHandoff();
    await flushMicrotasks();

    expect(mounted.html()).toContain('Continue to Krotri Chat');
    const staleContinue = findElement(
      mounted.tree(),
      el => el.type === 'button' && el.props.children === 'Continue to Krotri Chat',
    );
    expect(staleContinue).toBeDefined();

    // Observe byte-level zeroing of the held 32-byte 0x5a subkey buffer.
    const wipedSubkeys: number[][] = [];
    const origFill = Uint8Array.prototype.fill;
    vi.spyOn(Uint8Array.prototype, 'fill').mockImplementation(function (this: Uint8Array, value: number, start?: number, end?: number) {
      if (value === 0 && this.length === 32 && this[0] === 0x5a && this[31] === 0x5a) {
        wipedSubkeys.push(Array.from(this));
      }
      return origFill.call(this, value, start, end);
    });

    vi.advanceTimersByTime(119_000);
    await flushMicrotasks();
    expect(wipedSubkeys).toHaveLength(0);
    expect(mounted.html()).toContain('Continue to Krotri Chat');

    vi.advanceTimersByTime(1_000);
    await flushMicrotasks();

    expect(wipedSubkeys).toHaveLength(1);
    const restartHtml = mounted.html();
    expect(restartHtml).toContain('This sign-in expired before you continued.');
    expect(restartHtml).toContain('<a class="primary-btn" href="https://chat.krotri.app/auth/android/callback?error=server_error&amp;error_description=');
    expect(restartHtml).toContain('Return to Krotri Chat</a>');
    expect(mocks.completeHandoff).not.toHaveBeenCalled();
    expect(replaceSpy).not.toHaveBeenCalled();

    // A stale click on the pre-expiry button does nothing after the subkey is wiped.
    (staleContinue!.props.onClick as () => void)();
    await flushMicrotasks();
    expect(mocks.completeHandoff).not.toHaveBeenCalled();
    expect(mocks.sealHandoffKey).not.toHaveBeenCalled();
  });
});
