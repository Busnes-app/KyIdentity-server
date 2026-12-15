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
  createKeyringDevice: vi.fn(),
  getKeyringPasskey: vi.fn(),
  requestGrant: vi.fn(),
  newTransferRequest: vi.fn(),
  pinApproverNonce: vi.fn(),
  requesterSAS: vi.fn(),
  openTransfer: vi.fn(),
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
  isCancelled: (err: unknown) => err instanceof Error && err.message === 'cancelled',
  useStepUp: () => ({ stepUpPrompt: null, requestGrant: mocks.requestGrant }),
}));

vi.mock('../keyringDevice', () => ({
  createKeyringDevice: mocks.createKeyringDevice,
  findKeyringDevice: mocks.findKeyringDevice,
  forgetKeyringDevice: mocks.forgetKeyringDevice,
}));

vi.mock('../keyringPRF', () => ({
  getKeyringPasskey: mocks.getKeyringPasskey,
  keyringPRFAvailable: mocks.keyringPRFAvailable,
}));

vi.mock('../keyringCrypto', async () => {
  const actual = await vi.importActual<typeof import('../keyringCrypto')>('../keyringCrypto');
  return {
    ...actual,
    unwrapRoot: mocks.unwrapRoot,
    unwrapAppKey: mocks.unwrapAppKey,
    sealHandoffKey: mocks.sealHandoffKey,
    newTransferRequest: mocks.newTransferRequest,
    pinApproverNonce: mocks.pinApproverNonce,
    requesterSAS: mocks.requesterSAS,
    openTransfer: mocks.openTransfer,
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

function mountHandoff(user = testUser) {
  let latest: ReactNode = null;
  const renderNow = () => {
    hooks.beginRender();
    latest = KeyringHandoff({ user });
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

// Vault keyring design §5.4, test 16 (a)-(c): an export-only session's handoff page only
// reads. The real keyring API runs against a fetch spy that records every request.
describe('KeyringHandoff export-only mode', () => {
  const exportUser = { ...testUser, enrollment: { required: false, allowedMethods: [], deadline: 0, enrolled: false, restricted: false, exportOnly: true } };
  const ids = { device: '26142ca4-a93c-4dc3-b314-dad35b7fb820', recovery: '26142ca4-a93c-4dc3-b314-dad35b7fb821', prf: '26142ca4-a93c-4dc3-b314-dad35b7fb822' };
  const credential = 'A'.repeat(22);
  const base = '/api/user/keyring';
  let calls: string[];
  let replaceSpy: ReturnType<typeof vi.fn>;
  let details: Record<string, unknown>;

  beforeEach(async () => {
    hooks.reset();
    vi.clearAllMocks();
    const api = await vi.importActual<typeof import('../keyringAPI')>('../keyringAPI');
    mocks.loadHandoff.mockImplementation(api.loadHandoff);
    mocks.fetchWrapper.mockImplementation(api.fetchWrapper);
    mocks.completeHandoff.mockImplementation(api.completeHandoff);
    mocks.cancelHandoff.mockImplementation(api.cancelHandoff);
    mocks.provisionApp.mockImplementation(api.provisionApp);
    replaceSpy = vi.fn();
    vi.stubGlobal('window', { location: { search: '?interaction=ix-1', replace: replaceSpy } });
    details = {
      ...makeDetails({ client_id: 'kyvault', app_name: 'Krotri Vault', redirect_uri: 'https://vault.krotri.app/identity/connect/oidc-signin', native_callback: false }),
      wrappers: [{ kind: 'device', id: ids.device }, { kind: 'recovery', id: ids.recovery }, { kind: 'prf', id: ids.prf, credential_id: credential }],
    };
    calls = [];
    vi.stubGlobal('fetch', vi.fn((path: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      if (path !== '/api/auth/csrf') calls.push(`${method} ${path}`);
      const json = (body: unknown) => Promise.resolve(new Response(JSON.stringify(body), { status: 200 }));
      if (path === '/api/auth/csrf') return json({ csrfToken: 'csrf' });
      if (method === 'GET' && path === `${base}/handoff/ix-1`) return json(details);
      const wrapper = /^\/api\/user\/keyring\/wrappers\/(.+)$/.exec(path);
      if (method === 'GET' && wrapper) {
        const kind = Object.entries(ids).find(([, id]) => id === wrapper[1])?.[0];
        return json({ id: wrapper[1], kind, sealed: 'C'.repeat(80), ...(kind === 'prf' ? { credential_id: credential } : {}) });
      }
      if (method === 'POST' && path === `${base}/handoff/ix-1/complete`) return json({ redirect_uri: 'https://vault.krotri.app/identity/connect/oidc-signin', code: 'c1', state: 'st-1' });
      if (method === 'DELETE' && path === `${base}/handoff/ix-1`) return json({ redirect_uri: 'https://vault.krotri.app/identity/connect/oidc-signin', state: 'st-1' });
      return Promise.resolve(new Response('{"error":"export_only"}', { status: 403 }));
    }));
    mocks.keyringPRFAvailable.mockResolvedValue(false);
    mocks.findKeyringDevice.mockResolvedValue(undefined);
    mocks.getKeyringPasskey.mockResolvedValue({} as CryptoKey);
    mocks.createKeyringDevice.mockResolvedValue({ device: { id: ids.device, capability: 'new-cap' }, wrapper: { id: ids.device, kind: 'device', sealed: 'C'.repeat(80) } });
    mocks.requestGrant.mockResolvedValue('grant');
    mocks.unwrapRoot.mockImplementation(async () => new Uint8Array(32).fill(0x11));
    mocks.unwrapAppKey.mockImplementation(async () => new Uint8Array(32).fill(0x5a));
    mocks.sealHandoffKey.mockResolvedValue({ sealed: 'sealed-kh', sender_key: 'xwing:1' });
  });

  afterEach(() => {
    hooks.reset();
    vi.unstubAllGlobals();
  });

  const button = (tree: ReactNode, text: string) =>
    findElement(tree, el => el.type === 'button' && el.props.children === text)?.props.onClick as (() => void) | undefined;

  // Only the handoff read, one wrapper read and complete; no step-up, no write; the key leaves in the fragment.
  const expectReadOnlyDelivery = (wrapper: string) => {
    expect(calls).toEqual([`GET ${base}/handoff/ix-1`, `GET ${base}/wrappers/${wrapper}`, `POST ${base}/handoff/ix-1/complete`]);
    expect(mocks.requestGrant).not.toHaveBeenCalled();
    expect(mocks.createKeyringDevice).not.toHaveBeenCalled();
    expect(replaceSpy).toHaveBeenCalledOnce();
    expect(new URL(replaceSpy.mock.calls[0][0] as string).hash).toContain('kh=sealed-kh');
  };

  it('(a) unlocks with KYR1 on a fresh browser, with no trust option and no transfer', async () => {
    const mounted = mountHandoff(exportUser);
    await flushMicrotasks();
    const html = mounted.html();
    expect(html).toContain('Unlock with Emergency Kit');
    expect(html).not.toContain('Trust this browser');
    expect(html).not.toContain('Approve from another trusted browser');

    const { formatRecoveryKey, newKeyringSecret } = await vi.importActual<typeof import('../keyringCrypto')>('../keyringCrypto');
    const input = findElement(mounted.tree(), el => el.props.id === 'handoff-recovery');
    (input!.props.onChange as (e: unknown) => void)({ target: { value: formatRecoveryKey(newKeyringSecret()) } });
    await flushMicrotasks();
    const form = findElement(mounted.tree(), el => el.type === 'form');
    (form!.props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} });
    await flushMicrotasks(60);
    expectReadOnlyDelivery(ids.recovery);
  });

  it('(b) unlocks with a PRF passkey on a fresh browser', async () => {
    mocks.keyringPRFAvailable.mockResolvedValue(true);
    const mounted = mountHandoff(exportUser);
    await flushMicrotasks();
    expect(mounted.html()).not.toContain('Trust this browser');
    button(mounted.tree(), 'Unlock with passkey')!();
    await flushMicrotasks(60);
    expect(mocks.getKeyringPasskey).toHaveBeenCalledOnce();
    expectReadOnlyDelivery(ids.prf);
  });

  it('(c) unlocks on a trusted browser with its device wrapper', async () => {
    mocks.findKeyringDevice.mockResolvedValue({ id: ids.device, capability: 'dev-cap', secret: {} as CryptoKey });
    mountHandoff(exportUser);
    await flushMicrotasks(60);
    expectReadOnlyDelivery(ids.device);
  });

  it('shows the locked state with Cancel, never setup or provisioning', async () => {
    const ready = details;
    for (const [change, trusted] of [[{ keyring_version: '', wrappers: [] }, false], [{ app_key: null }, true], [{ app_key: { key_version: 2, sealed: '' } }, true]] as const) {
      hooks.reset();
      calls = [];
      details = { ...ready, ...change };
      mocks.findKeyringDevice.mockResolvedValue(trusted ? { id: ids.device, capability: 'dev-cap', secret: {} as CryptoKey } : undefined);
      const mounted = mountHandoff(exportUser);
      await flushMicrotasks(60);
      const html = mounted.html();
      expect(html).toContain('is locked');
      expect(html).not.toContain('Set up suite keyring');
      expect(html).not.toContain('Enable encryption for');
      expect(calls).toEqual(trusted ? [`GET ${base}/handoff/ix-1`, `GET ${base}/wrappers/${ids.device}`] : [`GET ${base}/handoff/ix-1`]);
      button(mounted.tree(), 'Cancel sign-in')!();
      await flushMicrotasks();
      expect(calls.at(-1)).toBe(`DELETE ${base}/handoff/ix-1`);
    }
    expect(mocks.requestGrant).not.toHaveBeenCalled();
    expect(mocks.provisionApp).not.toHaveBeenCalled();
  });

  it('an ordinary session still offers trust and transfer', async () => {
    const mounted = mountHandoff();
    await flushMicrotasks();
    expect(mounted.html()).toContain('Trust this browser');
    expect(mounted.html()).toContain('Approve from another trusted browser');
  });
});

// The new browser on the sign-in page, approved from another trusted browser. Trusting this
// browser needs a step-up, taken before the claim so cancelling it never spends the approval.
describe('KeyringHandoff approval from another browser', () => {
  const base = '/api/user/keyring';
  const transferID = '26142ca4-a93c-4dc3-b314-dad35b7fb8aa';
  const good = 'A'.repeat(43);
  let calls: string[];
  let grants: (string | undefined)[];

  beforeEach(() => {
    hooks.reset();
    vi.clearAllMocks();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    vi.stubGlobal('window', {
      location: { search: '?interaction=ix-t', replace: vi.fn() },
      setTimeout: (fn: () => void, ms?: number) => globalThis.setTimeout(fn, ms),
      clearTimeout: (id: ReturnType<typeof setTimeout>) => globalThis.clearTimeout(id),
      setInterval: (fn: () => void, ms?: number) => globalThis.setInterval(fn, ms),
      clearInterval: (id: ReturnType<typeof setInterval>) => globalThis.clearInterval(id),
    });
    calls = [];
    grants = [];
    let polls = 0;
    vi.stubGlobal('fetch', vi.fn((path: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      const json = (body: unknown, status = 200) => Promise.resolve(new Response(status === 204 ? null : JSON.stringify(body), { status }));
      if (path === '/api/auth/csrf') return json({ csrfToken: 'csrf' });
      calls.push(`${method} ${path}`);
      const transfer = `${base}/transfers/${transferID}`;
      if (method === 'POST' && path === `${base}/transfers`) return json({ expires_at: 2_000_000_000 });
      if (method === 'GET' && path === transfer) {
        polls += 1;
        return json({ state: polls === 1 ? 'nonce_set' : 'approved', n_a: good, vk_a: good });
      }
      if (method === 'POST' && path === transfer + '/reveal') return json(null, 204);
      if (method === 'POST' && path === transfer + '/claim') return json({ sender_key: 'xwing:1', sealed: 'A'.repeat(1559), signature: 'A'.repeat(86) });
      if (method === 'DELETE' && path === transfer) return json(null, 204);
      if (method === 'POST' && path === `${base}/wrappers`) {
        grants.push(new Headers(init?.headers).get('X-KyIdentity-StepUp') ?? undefined);
        return json(null, 204);
      }
      return Promise.resolve(new Response('{}', { status: 404 }));
    }));
    mocks.loadHandoff.mockResolvedValue(makeDetails({ native_callback: true }));
    mocks.keyringPRFAvailable.mockResolvedValue(false);
    mocks.findKeyringDevice.mockResolvedValue(undefined);
    mocks.createKeyringDevice.mockResolvedValue({
      device: { id: '26142ca4-a93c-4dc3-b314-dad35b7fb820', capability: 'new-cap' },
      wrapper: { id: '26142ca4-a93c-4dc3-b314-dad35b7fb820', kind: 'device', sealed: 'C'.repeat(80) },
    });
    mocks.newTransferRequest.mockImplementation(async () => ({
      id: transferID, recipient_key: 'k', commit: good, transcript: new Uint8Array(1),
      nN: new Uint8Array(32), privateKey: new Uint8Array(32),
    }));
    mocks.requesterSAS.mockResolvedValue('000042');
    mocks.openTransfer.mockImplementation(async () => { calls.push('open'); return new Uint8Array(32).fill(0x11); });
    mocks.unwrapAppKey.mockImplementation(async () => new Uint8Array(32).fill(0x5a));
  });

  afterEach(() => {
    hooks.reset();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  const button = (tree: ReactNode, text: string) =>
    findElement(tree, el => el.type === 'button' && el.props.children === text)?.props.onClick as (() => void) | undefined;

  async function approveFromAnotherBrowser(trust: boolean) {
    const mounted = mountHandoff();
    await flushMicrotasks(60);
    if (!trust) {
      const box = findElement(mounted.tree(), el => el.type === 'input' && el.props.type === 'checkbox');
      (box!.props.onChange as (e: { target: { checked: boolean } }) => void)({ target: { checked: false } });
      await flushMicrotasks();
    }
    button(mounted.tree(), 'Approve from another trusted browser')!();
    await flushMicrotasks(60);
    await vi.advanceTimersByTimeAsync(2_500); // the poll that sees the approval
    await flushMicrotasks(60);
    return mounted;
  }

  it('trusting this browser takes the step-up before the claim and registers with that grant', async () => {
    mocks.requestGrant.mockImplementation(async () => { calls.push('step-up'); return 'grant-1'; });
    const mounted = await approveFromAnotherBrowser(true);
    const claim = calls.indexOf(`POST ${base}/transfers/${transferID}/claim`);
    expect(calls.indexOf('step-up')).toBeGreaterThan(-1);
    expect(calls.indexOf('step-up')).toBeLessThan(claim);
    expect(mocks.requestGrant).toHaveBeenCalledTimes(1);
    expect(grants).toEqual(['grant-1']);
    expect(mounted.html()).toContain('Continue to Krotri Chat');
  });

  it('a one-time unlock claims with no step-up and trusts nothing', async () => {
    const mounted = await approveFromAnotherBrowser(false);
    expect(calls).toContain(`POST ${base}/transfers/${transferID}/claim`);
    expect(mocks.requestGrant).not.toHaveBeenCalled();
    expect(mocks.createKeyringDevice).not.toHaveBeenCalled();
    expect(grants).toEqual([]);
    expect(mounted.html()).toContain('Continue to Krotri Chat');
  });

  it('cancelling the step-up never claims, cancels the request and says why', async () => {
    mocks.requestGrant.mockRejectedValue(new Error('cancelled'));
    const mounted = await approveFromAnotherBrowser(true);
    expect(calls).not.toContain(`POST ${base}/transfers/${transferID}/claim`);
    expect(calls).not.toContain('open');
    expect(calls.at(-1)).toBe(`DELETE ${base}/transfers/${transferID}`);
    expect(grants).toEqual([]);
    expect(mounted.html()).toContain('didn’t use the approval');
  });
});
