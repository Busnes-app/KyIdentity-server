import 'fake-indexeddb/auto';
import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const mocks = vi.hoisted(() => ({ requestGrant: vi.fn(), runRequester: vi.fn(), passkey: vi.fn() }));

vi.mock('react', async () => ({
  ...await vi.importActual<typeof import('react')>('react'),
  useState: hooks.useState, useRef: hooks.useRef, useEffect: hooks.useEffect,
}));
vi.mock('../brand', async () => ({ ...await vi.importActual<typeof import('../brand')>('../brand'), profile: 'krotri' }));
vi.mock('./AuthFrame', () => ({ AuthFrame: ({ children }: { children?: ReactNode }) => children }));
vi.mock('./StepUpPrompt', () => ({
  isCancelled: (err: unknown) => err instanceof Error && err.message === 'cancelled',
  useStepUp: () => ({ stepUpPrompt: null, requestGrant: mocks.requestGrant }),
}));
vi.mock('../keyringTransfer', async () => ({
  ...await vi.importActual<typeof import('../keyringTransfer')>('../keyringTransfer'), runRequester: mocks.runRequester,
}));
vi.mock('../keyringPRF', () => ({ keyringPRFAvailable: async () => true, getKeyringPasskey: mocks.passkey }));

import { KeyringHandoff } from './KeyringHandoff';
import { createKeyringDevice } from '../keyringDevice';
import { encodeKeyringBytes, formatRecoveryKey, importKeyringSecret, newKeyringSecret, newWrappedAppKey, wrapRoot } from '../keyringCrypto';
import type { RingContext } from '../keyringCrypto';

// The hosted page with its real cryptography and device storage, against a small server that
// decides on the key's delivery as internal/api/keyring_handoff.go does: a registered
// device's capability, or a single-use step-up for exactly this request.
const base = '/api/user/keyring';
const user: Parameters<typeof KeyringHandoff>[0]['user'] = { id: 'usr-1', username: 'alice', displayName: 'Alice', email: 'alice@example.test', role: 'user' };
const ids = { issuer: 'https://id.example.test', org_id: '00000000-0000-4000-8000-000000000001', user_id: 'usr-1' };

type Wrapper = { id: string; kind: string; sealed: string; device_hash?: string; credential_id?: string };
type Server = {
  client: string; version: string; wrappers: Wrapper[]; app: { key_version: number; sealed: string } | null; native: boolean;
  grants: Map<string, string>; calls: string[]; completed: { delivered: boolean }[]; fail: Record<string, number>;
};
let server: Server;
let interaction = 0;
let replaced: string[];
let pk = '';

async function hash(capability: string | null) {
  if (!capability) return '';
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(capability));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

async function answer(path: string, init?: RequestInit): Promise<Response> {
  const method = init?.method ?? 'GET';
  const op = `${method} ${path}`;
  const json = (body: unknown, status = 200) => new Response(status === 204 ? null : JSON.stringify(body), { status });
  if (path === '/api/auth/csrf') return json({ csrfToken: 'csrf' });
  server.calls.push(op.replace(/handoff\/ix-\d+/, 'handoff/ix'));
  const failure = Object.entries(server.fail).find(([part]) => op.endsWith(part));
  if (failure) { delete server.fail[failure[0]]; return json({ error: 'refused' }, failure[1]); }
  const headers = new Headers(init?.headers);
  const body = typeof init?.body === 'string' ? JSON.parse(init.body) : {};
  const spend = () => {
    const token = headers.get('X-KyIdentity-StepUp') ?? '';
    const ok = server.grants.get(token) === op;
    server.grants.delete(token);
    return ok;
  };
  const device = await hash(headers.get('X-Ky-Keyring-Device'));
  const trusted = () => server.wrappers.some(w => w.kind === 'device' && w.device_hash === device);
  const wrapper = server.wrappers.find(w => path === `${base}/wrappers/${w.id}`);
  if (method === 'GET' && wrapper) return json(wrapper);
  if (op === `POST ${base}`) {
    if (!spend()) return json({ error: 'step_up_required' }, 403);
    if (server.version) return json({ error: 'keyring_conflict' }, 409);
    server.version = body.keyring_version;
    server.wrappers = [body.device, body.recovery];
    return json(null, 204);
  }
  if (op === `POST ${base}/wrappers`) {
    if (!spend()) return json({ error: 'step_up_required' }, 403);
    server.wrappers.push(body.wrapper);
    return json(null, 204);
  }
  if (op === `PUT ${base}/apps/kyvault`) {
    if (!spend()) return json({ error: 'step_up_required' }, 403);
    server.app = { key_version: body.key_version, sealed: body.sealed };
    return json(null, 204);
  }
  const handoff = `${base}/handoff/ix-${interaction}`;
  if (op === `GET ${handoff}`) {
    return json({
      ...ids, keyring_version: server.version, client_id: server.client, app_name: 'Vault', redirect_uri: 'https://vault.example.test/cb',
      state: 'st-1', keyring_pk: pk, nonce: 'n-1', wrappers: server.wrappers, app_key: server.app, native_callback: server.native, expires_in_ms: 600_000,
    });
  }
  if (op === `POST ${handoff}/provision-app`) {
    if (!trusted()) return json({ error: 'denied' }, 403);
    if (server.app) return json({ error: 'conflict' }, 409);
    server.app = { key_version: body.key_version, sealed: body.sealed };
    return json(null, 204);
  }
  if (op === `POST ${handoff}/complete`) {
    server.completed.push({ delivered: (trusted() || spend()) && !!server.app?.sealed });
    return json({ redirect_uri: 'https://vault.example.test/cb', code: 'code-1', state: 'st-1' });
  }
  return json({ error: 'not_found' }, 404);
}

function find(node: ReactNode, match: (el: ReactElement<Record<string, unknown>>) => boolean): ReactElement<Record<string, unknown>> | undefined {
  if (Array.isArray(node)) return node.map(n => find(n, match)).find(Boolean);
  if (!isValidElement<Record<string, unknown>>(node)) return undefined;
  if (match(node)) return node;
  if (typeof node.type === 'function') return find((node.type as (p: Record<string, unknown>) => ReactNode)(node.props), match);
  return find(node.props.children as ReactNode, match);
}

let tree: ReactNode;
// Cryptography runs off the main thread: the page is settled once none of it has been in
// flight for a while, however slow the machine is.
let working = 0;
const settle = async () => {
  for (let quiet = 0; quiet < 30; quiet = working ? 0 : quiet + 1) await new Promise(resolve => setImmediate(resolve));
};
const shown = () => renderToStaticMarkup(tree);
const field = (id: string) => find(tree, el => el.props.id === id)!;
const text = (node: ReactNode): string => Array.isArray(node) ? node.map(text).join('') : isValidElement<{ children?: ReactNode }>(node) ? text(node.props.children) : typeof node === 'string' ? node : '';

let Page = KeyringHandoff;
async function open(as = user) {
  hooks.reset();
  interaction += 1;
  vi.stubGlobal('window', {
    location: { search: `?interaction=ix-${interaction}`, replace: (url: string) => { replaced.push(url); } },
    setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {}, print: () => {},
  });
  const render = () => { hooks.beginRender(); tree = Page({ user: as }); hooks.commitEffects(); };
  hooks.setRerender(render);
  render();
  await settle();
}
async function press(label: string) {
  (find(tree, el => el.type === 'button' && text(el.props.children as ReactNode).trim() === label)!.props.onClick as () => void)();
  await settle();
}
async function type(id: string, value: string) {
  (field(id).props.onChange as (e: unknown) => void)({ target: { value } });
  await settle();
}
async function submit(id: string) {
  const form = find(tree, el => el.type === 'form' && !!find(el.props.children as ReactNode, c => c.props.id === id))!;
  (form.props.onSubmit as (e: unknown) => void)({ preventDefault() {} });
  await settle();
}
async function trust(on: boolean) {
  (find(tree, el => el.type === 'input' && el.props.type === 'checkbox')!.props.onChange as (e: unknown) => void)({ target: { checked: on } });
  await settle();
}
const asked = () => mocks.requestGrant.mock.calls.map(c => (c[1] as string).replace(/handoff\/ix-\d+/, 'handoff/ix'));
const ran = (op: string) => server.calls.filter(c => c === op).length;
const complete = `POST ${base}/handoff/ix/complete`;
const provision = `POST ${base}/handoff/ix/provision-app`;

/** A keyring made in another browser; returns its Emergency Kit and root. */
async function otherBrowsersKeyring(withApp = true) {
  const context: RingContext = { ...ids, keyring_version: crypto.randomUUID() };
  const root = newKeyringSecret();
  const secret = newKeyringSecret();
  const kit = formatRecoveryKey(secret);
  const recovery = crypto.randomUUID();
  server.version = context.keyring_version;
  server.wrappers = [{ id: recovery, kind: 'recovery', sealed: await wrapRoot({ context, id: recovery, kind: 'recovery' }, await importKeyringSecret(secret), root) }];
  if (withApp) {
    const key = await newWrappedAppKey({ context, client: 'kyvault', version: 1 }, root);
    server.app = { key_version: 1, sealed: key.sealed };
  }
  return { kit, root, context };
}

async function setUp() {
  await press('Set up encryption');
  const kit = text(find(tree, el => el.type === 'code')!.props.children as ReactNode);
  await type('handoff-kit-confirm', kit);
  await submit('handoff-kit-confirm');
}

describe('KeyringHandoff on hosted', () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    server = { client: 'kyvault', version: '', wrappers: [], app: null, native: false, grants: new Map(), calls: [], completed: [], fail: {} };
    replaced = [];
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    pk = encodeKeyringBytes(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)));
    vi.stubGlobal('fetch', vi.fn(answer));
    for (const name of ['importKey', 'generateKey', 'exportKey', 'deriveBits', 'deriveKey', 'encrypt', 'decrypt', 'digest'] as const) {
      const real = (crypto.subtle[name] as (...args: unknown[]) => Promise<unknown>).bind(crypto.subtle);
      vi.spyOn(crypto.subtle, name).mockImplementation((...args: unknown[]) => {
        working += 1;
        return real(...args).finally(() => { working -= 1; }) as never;
      });
    }
    let n = 0;
    mocks.requestGrant.mockImplementation(async (_reason: string, operation: string) => {
      const token = `grant-${++n}`;
      server.grants.set(token, operation);
      return token;
    });
  });
  afterEach(() => { Page = KeyringHandoff; hooks.reset(); vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

  it('the first sign-in sets up encryption and delivers the key after one confirmation', async () => {
    await open();
    await setUp();
    expect(asked()).toEqual([`POST ${base}`]);
    expect(server.app?.key_version).toBe(1);
    expect(server.completed).toEqual([{ delivered: true }]);
    expect(replaced).toHaveLength(1);
    expect(new URL(replaced[0]).hash).toContain('kh=');
    // The next sign-in in this browser needs no confirmation at all.
    await open();
    expect(asked()).toHaveLength(1);
    expect(server.completed).toEqual([{ delivered: true }, { delivered: true }]);
  });

  it('a set-up whose first key is refused offers the button, and still proves the browser', async () => {
    server.fail = { '/provision-app': 403 };
    await open();
    await setUp();
    expect(shown()).toContain('Enable encryption for Vault');
    expect(server.completed).toEqual([]);
    await press('Enable encryption for Vault');
    expect(asked()).toEqual([`POST ${base}`, `PUT ${base}/apps/kyvault`]);
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('a set-up whose first key fails says so and can go on', async () => {
    server.fail = { '/provision-app': 503 };
    await open();
    await setUp();
    expect(shown()).toContain('role="alert"');
    await press('Enable encryption for Vault');
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('a set-up never replaces a key the app has meanwhile', async () => {
    await open();
    server.app = { key_version: 3, sealed: '' }; // revoked
    await setUp();
    expect(shown()).toContain('its encryption key was revoked');
    expect(server.app).toEqual({ key_version: 3, sealed: '' });
    expect(server.completed).toEqual([]);
  });

  it('an unlock without trusting the browser proves itself by one confirmation', async () => {
    const { kit } = await otherBrowsersKeyring();
    await open();
    await trust(false);
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    expect(asked()).toEqual([complete]);
    expect(server.completed).toEqual([{ delivered: true }]);
    expect(server.wrappers).toHaveLength(1);
    expect(replaced).toHaveLength(1);
  });

  it('cancelling that confirmation completes nothing and keeps the page', async () => {
    const { kit } = await otherBrowsersKeyring();
    mocks.requestGrant.mockRejectedValueOnce(new Error('cancelled'));
    await open();
    await trust(false);
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    expect(ran(complete)).toBe(0);
    expect(replaced).toEqual([]);
    expect(shown()).toContain('Or enter your Emergency Kit');
    expect(shown()).not.toContain('role="alert"');
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('cancelling it after a passkey does not ask for the next passkey', async () => {
    const { root, context } = await otherBrowsersKeyring();
    const material = newKeyringSecret();
    for (let i = 0; i < 2; i++) {
      const id = crypto.randomUUID();
      server.wrappers.push({ id, kind: 'prf', credential_id: 'A'.repeat(22), sealed: await wrapRoot({ context, id, kind: 'prf' }, await importKeyringSecret(new Uint8Array(material)), root) });
    }
    mocks.passkey.mockImplementation(() => importKeyringSecret(new Uint8Array(material)));
    mocks.requestGrant.mockRejectedValue(new Error('cancelled'));
    await open();
    await trust(false);
    await press('Unlock with passkey');
    expect(mocks.passkey).toHaveBeenCalledTimes(1);
    expect(mocks.requestGrant).toHaveBeenCalledTimes(1);
    expect(ran(complete)).toBe(0);
  });

  it('trusting the browser needs only that one confirmation', async () => {
    const { kit } = await otherBrowsersKeyring();
    await open();
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    expect(asked()).toEqual([`POST ${base}/wrappers`]);
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('without trust, the app’s first key is made only once the sign-in is confirmed', async () => {
    const { kit } = await otherBrowsersKeyring(false);
    await open();
    await trust(false);
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    mocks.requestGrant.mockRejectedValueOnce(new Error('cancelled'));
    await press('Enable encryption for Vault');
    expect(server.app).toBeNull();
    await press('Enable encryption for Vault');
    expect(asked().slice(1)).toEqual([complete, `PUT ${base}/apps/kyvault`]);
    expect(ran(provision)).toBe(0);
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('a phone app is confirmed before the tap, and again when the tap comes late', async () => {
    const { kit } = await otherBrowsersKeyring();
    server.native = true;
    const clock = vi.spyOn(Date, 'now');
    const start = 1_800_000_000_000;
    clock.mockReturnValue(start);
    for (const [late, want] of [[60_000, 1], [4 * 60_000 + 1, 2]]) {
      mocks.requestGrant.mockClear();
      await open();
      await trust(false);
      await type('handoff-recovery', kit);
      await submit('handoff-recovery');
      expect(asked()).toEqual([complete]);
      clock.mockReturnValue(start + late);
      await press('Continue to Vault');
      expect(asked()).toHaveLength(want);
      expect(server.completed.at(-1)).toEqual({ delivered: true });
      clock.mockReturnValue(start);
    }
  });

  it('a second try after a failure is confirmed anew', async () => {
    const { kit } = await otherBrowsersKeyring();
    server.fail = { '/complete': 503 };
    await open();
    for (let i = 0; i < 2; i++) {
      await trust(false);
      await type('handoff-recovery', kit);
      await submit('handoff-recovery');
      if (i === 0) { expect(replaced).toEqual([]); await press('Try again'); }
    }
    expect(asked()).toEqual([complete, complete]);
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('a browser that is no longer trusted at the second try is confirmed', async () => {
    const { kit } = await otherBrowsersKeyring();
    await open();
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    mocks.requestGrant.mockClear();

    server.fail = { '/complete': 503 };
    await open();
    expect(asked()).toEqual([]);
    server.wrappers = server.wrappers.filter(w => w.kind !== 'device');
    await press('Try again');
    await trust(false);
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    expect(asked()).toEqual([complete]);
    expect(server.completed.at(-1)).toEqual({ delivered: true });
  });

  it('an approval from another browser is confirmed before it is used up', async () => {
    const { root } = await otherBrowsersKeyring();
    let used = 0;
    mocks.runRequester.mockImplementation(async (_context: RingContext, { beforeClaim }: { beforeClaim: () => Promise<void> }) => {
      await beforeClaim();
      used += 1;
      return new Uint8Array(root);
    });
    mocks.requestGrant.mockRejectedValueOnce(new Error('cancelled'));
    await open();
    await trust(false);
    await press('Approve from another trusted browser');
    expect(used).toBe(0);
    await press('Approve from another trusted browser');
    expect(used).toBe(1);
    expect(asked()).toEqual([complete, complete]);
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('self-hosted: the set-up keeps its button for the first key, and proves the browser', async () => {
    vi.resetModules();
    vi.doMock('../brand', async () => ({ ...await vi.importActual<typeof import('../brand')>('../brand'), profile: 'ky' }));
    Page = (await import('./KeyringHandoff')).KeyringHandoff;
    await open();
    await setUp();
    expect(shown()).toContain('Enable encryption for Vault');
    expect(ran(provision)).toBe(0);
    await press('Enable encryption for Vault');
    expect(asked()).toEqual([`POST ${base}`, `PUT ${base}/apps/kyvault`]);
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  it('self-hosted: every app keeps the way on without a key, with what is missing', async () => {
    vi.resetModules();
    vi.doMock('../brand', async () => ({ ...await vi.importActual<typeof import('../brand')>('../brand'), profile: 'ky' }));
    Page = (await import('./KeyringHandoff')).KeyringHandoff;
    server.client = 'kymessage';
    await open();
    expect(shown()).toContain('Continue without encryption key');
    expect(shown()).toContain('may stay locked');
  });

  it('going on without a key sends no proof', async () => {
    const { root, context } = await otherBrowsersKeyring(false);
    const { wrapper } = await createKeyringDevice(context, root);
    server.wrappers.push(wrapper);
    server.fail = { '/provision-app': 403 };
    await open();
    await press('Continue without encryption key');
    expect(server.completed).toEqual([{ delivered: false }]);
    expect(asked()).toEqual([]);
    const sent = vi.mocked(fetch).mock.calls.find(([path]) => String(path).endsWith('/complete'))![1];
    expect(new Headers(sent?.headers).has('X-Ky-Keyring-Device')).toBe(false);
  });

  it('says what the kit does and that only this one counts, while no keyring exists', async () => {
    await open();
    expect(shown()).toContain('opens all your encrypted apps');
    expect(shown()).not.toMatch(/keyring/i);
    expect(shown()).not.toContain('Only this kit counts');
    await press('Set up encryption');
    expect(shown()).toContain('Only this kit counts');
    expect(shown()).toContain('Cancel sign-in');
    expect(shown()).not.toMatch(/keyring/i);
    const { kit } = await otherBrowsersKeyring();
    await open();
    expect(shown()).toContain('Unlock with Emergency Kit');
    expect(shown()).not.toContain('Only this kit counts');
    expect(kit).toMatch(/^KYR1-/);
  });

  it('a keyring made meanwhile takes the kit page away and asks for the kit that counts', async () => {
    await open();
    await press('Set up encryption');
    const useless = text(find(tree, el => el.type === 'code')!.props.children as ReactNode);
    const { kit } = await otherBrowsersKeyring();
    await type('handoff-kit-confirm', useless);
    await submit('handoff-kit-confirm');
    expect(shown()).toContain('Encryption is already set up for this account');
    expect(shown()).not.toContain('Only this kit counts');
    expect(server.completed).toEqual([]);
    await type('handoff-recovery', kit);
    await submit('handoff-recovery');
    expect(server.completed).toEqual([{ delivered: true }]);
  });

  const way = 'Continue without encryption key';
  it.each(['kypost', 'kynotes', 'kydrive', 'kymessage', 'kymessages', 'kycalendar'])('%s opens nothing without its key, so a member is not offered it', async client => {
    server.client = client;
    await open();
    expect(shown()).not.toContain(way);
    expect(shown()).toContain('Cancel sign-in');
    await press('Set up encryption');
    expect(shown()).not.toContain(way);
    await otherBrowsersKeyring();
    await open();
    expect(shown()).toContain('Unlock with Emergency Kit');
    expect(shown()).not.toContain(way);
    expect(shown()).toContain('Cancel sign-in');
  });

  it('keeps it, with what is missing, for Vault, a Calendar administrator and unknown apps', async () => {
    await open();
    expect(shown()).toContain(way);
    expect(shown()).toContain('unless your vault has its own master password');
    server.client = 'kycalendar';
    await open({ ...user, role: 'admin' });
    expect(shown()).toContain(way);
    expect(shown()).toContain('need your signature');
    server.client = 'other-app';
    await open();
    expect(shown()).toContain(way);
    expect(shown()).toContain('may stay locked');
  });

  it('a revoked key and an export session keep it as before', async () => {
    server.client = 'kypost';
    const { root, context } = await otherBrowsersKeyring(false);
    await open({ ...user, enrollment: { required: true, allowedMethods: [], deadline: 0, enrolled: true, restricted: false, exportOnly: true } });
    expect(shown()).toContain(way);
    const { wrapper } = await createKeyringDevice(context, root);
    server.wrappers.push(wrapper);
    server.app = { key_version: 3, sealed: '' };
    await open();
    expect(shown()).toContain('its encryption key was revoked');
    expect(shown()).toContain(way);
  });
});
