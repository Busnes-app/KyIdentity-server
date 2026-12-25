import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const { requestGrant, fetchCSRF, cancelStepUp, verifyStepUp, prompt } = vi.hoisted(() => ({ requestGrant: vi.fn(), fetchCSRF: vi.fn(), cancelStepUp: vi.fn(), verifyStepUp: vi.fn(), prompt: { real: false } }));
vi.mock('react', async () => ({ ...await vi.importActual<typeof import('react')>('react'), useState: hooks.useState, useRef: hooks.useRef, useEffect: hooks.useEffect, useCallback: (fn: unknown) => hooks.useRef(fn).current }));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), fetchCSRF }));
vi.mock('../stepUp', async () => ({ ...await vi.importActual<typeof import('../stepUp')>('../stepUp'), cancelStepUp, verifyStepUp }));
vi.mock('./StepUpPrompt', async () => {
  const actual = await vi.importActual<typeof import('./StepUpPrompt')>('./StepUpPrompt');
  return { ...actual, useStepUp: () => prompt.real ? actual.useStepUp() : { requestGrant, stepUpPrompt: null } };
});

import { ApiError } from '../api';
import { exportError, exportRecovery, parseRecoveryRequest } from '../recoveryExport';
import { AdminSystems, recoveryRefusal, signsRecovery, SystemRowActions } from './AdminSystems';
import { RecoveryExport } from './RecoveryExport';
import type { PairedSystem } from '../types';

const nonce = 'ab'.repeat(32);
const ids = (n: number, from = 0) => Array.from({ length: n }, (_, i) => `person-${String(i + from).padStart(5, '0')}`);
const part = (over: Record<string, unknown> = {}) => ({ version: 2, nonce, part: 1, parts: 2, setCount: 1050, setSha256: 'cd'.repeat(32), subjects: ids(1000), ...over });
const json = JSON.stringify;
const queued = { success: true, active: 3, inactive: 1, deleted: 1, erased: 0 };
const system: PairedSystem = { id: 's1', name: 'Mail EU', systemType: 'suite_webhook', callbackUrl: 'https://mail.example.com/api/sync/events', status: 'failing',
  createdAt: '', groupsEnabled: false, reconcileHours: 0, provisioningHold: false };

describe("KyPost's request", () => {
  it('is read as KyPost writes it', () => {
    expect(parseRecoveryRequest(`\n${json(part())} `, 's1')).toMatchObject({ kind: 'evidence', part: 1, parts: 2, people: 1000, setCount: 1050, eventId: `${nonce}.1`, body: json(part()) });
    expect(parseRecoveryRequest(json({ nonce, subjects: ids(256) }), 's1')).toMatchObject({ kind: 'evidence', people: 256, eventId: nonce });
    expect(parseRecoveryRequest(json({ version: 2, nonce }), 's1')).toMatchObject({ kind: 'release', eventId: `${nonce}.release` });
  });
  it.each([
    ['cut off', json(part()).slice(0, -5)],
    ['two objects', json({ version: 2, nonce }) + json({ version: 2, nonce })],
    ['a list', json([part()])],
    ['no number', json({ version: 2 })],
    ['a damaged number', json({ version: 2, nonce: nonce.toUpperCase() })],
    ['another version', json({ version: 3, nonce })],
    ['an unknown field', json(part({ extra: 1 }))],
    ['a missing field', json({ ...part(), setSha256: undefined })],
    ['a part beyond the last', json(part({ part: 3 }))],
    ['eleven parts', json(part({ parts: 11, setCount: 10500 }))],
    ['too many people', json(part({ subjects: ids(1001) }))],
    ['nobody', json(part({ subjects: [] }))],
    ['a wrong order', json(part({ subjects: ['b', 'a'], setCount: 3 }))],
    ['somebody twice', json(part({ subjects: ['a', 'a'], setCount: 3 }))],
    ['a count that cannot be', json(part({ setCount: 1000 }))],
    ['an ID with other characters', json(part({ subjects: ['a b'], setCount: 2 }))],
    ['too many without parts', json({ nonce, subjects: ids(257) })],
  ])('is refused with %s', (_, text) => expect(() => parseRecoveryRequest(text, 's1')).toThrow());
  it('says what to copy instead when more than the request was pasted', () => {
    expect(() => parseRecoveryRequest(json({ run: { nonce, requests: [part()] }, restoreHeld: true }), 's1')).toThrow('one entry of run.requests');
    expect(() => parseRecoveryRequest(json({ challenge: { nonce, epoch: 'e', subjects: ['a'] } }), 's1')).toThrow('only its nonce and its subjects');
    expect(() => parseRecoveryRequest(json({ epoch: 'e', nonce, subjects: ['a'] }), 's1')).toThrow('only its nonce and its subjects');
  });
  it('keeps the limits that would cost a confirmation', () => {
    expect(() => parseRecoveryRequest(`{"version":2,${' '.repeat(1100)}"nonce":"${nonce}"}`, 's1')).toThrow('too long');
    expect(() => parseRecoveryRequest(json({ nonce, subjects: ['a'] }), 's1', true)).toThrow('connection is failing');
    expect(parseRecoveryRequest(json(part()), 's1', true).kind).toBe('evidence');
  });
  it('is refused when it names another connection', () => expect(() => parseRecoveryRequest(json({ systemId: 's2', nonce, subjects: ['a'] }), 's1')).toThrow('another connection'));
});

const issuedAt = '2026-12-25T00:00:00Z';
/** The server's answer to a request; bytes is what it signed. */
function answer(type: string, id: string, bytes: Uint8Array | string, status = 200) {
  return new Response(bytes as BodyInit, { status, headers: { 'X-KySignOn-Signature': 'v1=sig', 'X-KySignOn-Timestamp': issuedAt, 'X-KySignOn-Event-Type': type, 'X-KySignOn-Event-ID': id } });
}

const live = () => new AbortController().signal;

describe('the signed export', () => {
  const fetched = vi.fn();
  const announced = vi.fn();
  beforeEach(() => { fetched.mockReset(); announced.mockReset(); cancelStepUp.mockReset().mockResolvedValue(undefined); fetchCSRF.mockReset().mockResolvedValue('csrf'); vi.stubGlobal('fetch', fetched); vi.stubGlobal('window', { dispatchEvent: announced }); });
  afterEach(() => { vi.unstubAllGlobals(); });

  it('sends the pasted text and keeps the exact bytes of a large part', async () => {
    const body = json({ issuedAt, expiresAt: '2026-12-25T01:00:00Z', subjects: ids(1000).map(id => ({ id, name: 'Zoë 雪 '.repeat(500) })) }) + '\n ';
    const bytes = new TextEncoder().encode(body);
    expect(bytes.length).toBeGreaterThan(4 << 20);
    const text = `{ "nonce":"${nonce}",${json(part()).slice(1).replace(`"nonce":"${nonce}",`, '')}`; // spelled differently from what we would write
    fetched.mockResolvedValue(answer('recovery.evidence.part', `${nonce}.1`, bytes));
    const got = await exportRecovery('/x', parseRecoveryRequest(text, 's1'), 'grant', live());
    expect(fetched).toHaveBeenCalledTimes(1);
    expect(fetched.mock.calls[0][1]).toMatchObject({ method: 'POST', body: text, headers: { 'X-CSRF-Token': 'csrf', 'X-KyIdentity-StepUp': 'grant' } });
    const sent = JSON.parse(got.text) as Record<string, string>;
    expect(Object.keys(sent)).toEqual(['bodyBase64', 'signature', 'timestamp', 'eventType', 'eventId']);
    expect(Buffer.from(sent.bodyBase64, 'base64').equals(Buffer.from(bytes))).toBe(true);
    expect(got.validFor).toBe(3600_000);
  });
  it('gives a release statement five minutes', async () => {
    fetched.mockResolvedValue(answer('recovery.release', `${nonce}.release`, json({ issuedAt })));
    expect((await exportRecovery('/x', parseRecoveryRequest(json({ version: 2, nonce }), 's1'), 'grant', live())).validFor).toBe(300_000);
  });
  it('refuses an answer to another request, and says why the server refused one', async () => {
    const request = parseRecoveryRequest(json({ version: 2, nonce }), 's1');
    fetched.mockResolvedValueOnce(answer('recovery.release', `${'00'.repeat(32)}.release`, json({ issuedAt })));
    await expect(exportRecovery('/x', request, 'grant', live())).rejects.toThrow('another request');
    fetched.mockResolvedValueOnce(answer('', '', json({ error: 'recovery_evidence_unavailable', error_description: 'Review pairing first' }), 409));
    await expect(exportRecovery('/x', request, 'grant', live())).rejects.toThrow('Review pairing first');
  });
  it('gives the confirmation back when it is not used', async () => {
    const request = parseRecoveryRequest(json({ version: 2, nonce }), 's1');
    fetchCSRF.mockRejectedValueOnce(new Error('offline'));
    await expect(exportRecovery('/x', request, 'grant-1', live())).rejects.toThrow('offline');
    const closed = new AbortController();
    closed.abort();
    await expect(exportRecovery('/x', request, 'grant-2', closed.signal)).rejects.toThrow();
    expect(cancelStepUp.mock.calls.map(c => c[0] as string)).toEqual(['grant-1', 'grant-2']);
    expect(fetched).not.toHaveBeenCalled();
  });
  it('tells the app when the session has ended', async () => {
    fetched.mockResolvedValueOnce(answer('', '', json({ error: 'unauthorized' }), 401));
    await expect(exportRecovery('/x', parseRecoveryRequest(json({ version: 2, nonce }), 's1'), 'grant', live())).rejects.toThrow();
    expect((announced.mock.calls[0][0] as Event).type).toBe('kyidentity:unauthorized');
  });
  it('blames the proxy when the signature is missing, and says what each refusal means', async () => {
    fetched.mockResolvedValueOnce(new Response(json({ issuedAt })));
    await expect(exportRecovery('/x', parseRecoveryRequest(json({ version: 2, nonce }), 's1'), 'grant', live())).rejects.toThrow('proxy');
    const said = (status: number, code = 'x') => exportError(new ApiError(status, { error: code, error_description: 'the server says' }));
    expect(said(403, 'step_up_required')).toContain('confirmation has run out');
    expect(said(404)).toContain('this connection is gone');
    expect(said(500)).toContain('fault on this server');
    expect(said(409)).toBe('the server says');
  });
});

type Element = ReactElement<Record<string, unknown>>;
function all(node: ReactNode): Element[] {
  if (Array.isArray(node)) return node.flatMap(all);
  if (!isValidElement<Record<string, unknown>>(node)) return [];
  return [node, ...all(node.props.children as ReactNode)];
}

describe('the dialog', () => {
  const fetched = vi.fn();
  const settle = () => new Promise(resolve => setTimeout(resolve, 0));
  let tree: ReactNode;
  const render = () => { hooks.beginRender(); tree = (RecoveryExport as (p: object) => ReactNode)({ system, onClose: () => {} }); hooks.commitEffects(); };
  const words = (node: ReactNode): string => Array.isArray(node) ? node.map(words).join('') : isValidElement<Record<string, unknown>>(node) ? words(node.props.children as ReactNode) : typeof node === 'string' || typeof node === 'number' ? String(node) : '';
  const button = (label: string) => all(tree).find(el => el.type === 'button' && words(el) === label);
  const press = async (label: string) => { (button(label)!.props.onClick as () => void)(); await settle(); await settle(); };
  const paste = async (text: string) => {
    (all(tree).find(el => el.type === 'textarea')!.props.onChange as (e: unknown) => void)({ target: { value: text } }); await settle();
    (all(tree).find(el => el.type === 'form')!.props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} }); await settle();
  };
  beforeEach(() => {
    hooks.reset(); hooks.setRerender(render);
    fetched.mockReset(); cancelStepUp.mockReset().mockResolvedValue(undefined); fetchCSRF.mockReset().mockResolvedValue('csrf'); requestGrant.mockReset().mockResolvedValue('grant');
    vi.stubGlobal('fetch', fetched); vi.stubGlobal('window', { dispatchEvent: () => true });
    render();
  });
  afterEach(() => { hooks.reset(); vi.unstubAllGlobals(); vi.useRealTimers(); });

  it('names the connection by ID and address before anything is pasted', () => {
    for (const text of [system.id, system.callbackUrl]) expect(words(tree)).toContain(text);
  });
  it('asks for no confirmation while the request is wrong', async () => {
    await paste(json(part({ part: 9 })));
    expect(words(tree)).toContain('damaged or incomplete');
    expect(button('Sign')).toBeUndefined();
    expect(requestGrant).not.toHaveBeenCalled();
  });
  it('shows what is signed, then confirms exactly that operation once', async () => {
    await paste(json(part()));
    const shown = words(tree);
    for (const text of ['Mail EU', 'https://mail.example.com/api/sync/events', 'part 1 of 2', '1,000 people in this part', '1,050 people in all parts', nonce, 's1', "doesn't say which connection"]) expect(shown).toContain(text);
    expect(requestGrant).not.toHaveBeenCalled();
    fetched.mockResolvedValue(answer('recovery.evidence.part', `${nonce}.1`, json({ issuedAt, expiresAt: '2026-12-25T01:00:00Z' })));
    await press('Sign');
    expect(requestGrant.mock.calls.map(c => c[1] as string)).toEqual(['POST /api/admin/systems/s1/recovery-evidence']);
    expect(fetched.mock.calls.map(c => c[0] as string)).toEqual(['/api/admin/systems/s1/recovery-evidence']);
    expect(words(tree)).toContain('accepts it until');
    expect(button('Save as file')).toBeDefined();
    await press('Next request');
    expect(words(tree)).not.toContain(nonce);
  });
  it('uses the release route, and takes the statement away when it has run out', async () => {
    await paste(json({ version: 2, nonce }));
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
    fetched.mockResolvedValue(answer('recovery.release', `${nonce}.release`, json({ issuedAt })));
    (button('Sign')!.props.onClick as () => void)();
    await vi.advanceTimersByTimeAsync(1000);
    expect(requestGrant.mock.calls[0][1]).toBe('POST /api/admin/systems/s1/recovery-release');
    expect(button('Copy')).toBeDefined();
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(button('Copy')).toBeUndefined();
    expect(words(tree)).toContain('has run out');
    expect(hooks.state().some(value => json(value ?? null).includes('bodyBase64'))).toBe(false);
  });
  it('runs one attempt at a time', async () => {
    await paste(json(part()));
    let grant = (_: string) => {};
    requestGrant.mockImplementation(() => new Promise<string>(resolve => { grant = resolve; }));
    fetched.mockResolvedValue(answer('recovery.evidence.part', `${nonce}.1`, json({ issuedAt, expiresAt: '2026-12-25T01:00:00Z' })));
    const twice = button('Sign')!.props.onClick as () => void;
    twice();
    twice();
    await settle();
    expect(requestGrant).toHaveBeenCalledTimes(1);
    expect(button('Back')!.props.disabled).toBe(true);
    grant('grant');
    await settle(); await settle();
    expect(fetched).toHaveBeenCalledTimes(1);
    expect(button('Back')).toBeUndefined();
    expect(button('Next request')!.props.disabled).toBe(false);
  });
  it('signs nothing once it is closed, and gives the confirmation back', async () => {
    await paste(json({ version: 2, nonce }));
    let grant = (_: string) => {};
    requestGrant.mockImplementation(() => new Promise<string>(resolve => { grant = resolve; }));
    (button('Sign')!.props.onClick as () => void)();
    hooks.unmount();
    grant('late');
    await settle(); await settle();
    expect(fetched).not.toHaveBeenCalled();
    expect(cancelStepUp).toHaveBeenCalledWith('late');
  });
  it('asks with the real confirmation dialog, which names the server, and signs with its grant', async () => {
    prompt.real = true;
    vi.stubGlobal('document', { activeElement: null });
    try {
      hooks.reset(); hooks.setRerender(render); render();
      fetched.mockImplementation(async (path: string) => path.startsWith('/api/auth/step-up/methods') ? new Response(json({ methods: ['webauthn'] }))
        : answer('recovery.release', `${nonce}.release`, json({ issuedAt })));
      verifyStepUp.mockReset().mockResolvedValue('the-grant');
      await paste(json({ version: 2, nonce }));
      await press('Sign');
      expect(words(tree)).toContain("Sign for the recovery of 'Mail EU' at https://mail.example.com/api/sync/events?");
      (all(tree).find(el => el.props.id === 'admin-stepup-password')!.props.onChange as (e: unknown) => void)({ target: { value: 'secret' } });
      const confirm = () => all(tree).filter(el => el.type === 'form').at(-1)!;
      await vi.waitFor(() => expect(all(confirm()).find(el => el.props.type === 'submit')!.props.disabled).toBe(false));
      (confirm().props.onSubmit as (e: unknown) => void)({ preventDefault: () => {} });
      await vi.waitFor(() => expect(button('Save as file')).toBeDefined());
      expect(verifyStepUp.mock.calls[0][0]).toMatchObject({ password: 'secret', method: 'webauthn', operation: 'POST /api/admin/systems/s1/recovery-release' });
      expect((fetched.mock.calls.at(-1)![1] as RequestInit).headers).toMatchObject({ 'X-KyIdentity-StepUp': 'the-grant' });
    } finally { prompt.real = false; }
  });
  it('starts the resync with the number of the run, once', async () => {
    await paste(json(part()));
    fetched.mockImplementation(async (path: string) => new Response(json(path === '/api/auth/csrf' ? { csrfToken: 'csrf' } : queued)));
    await press('Start the resync of this run');
    expect(requestGrant.mock.calls).toEqual([[expect.stringContaining('People deleted here are deleted in the app too'), 'POST /api/admin/systems/s1/resync']]);
    const sent = fetched.mock.calls.filter(c => c[0] !== '/api/auth/csrf');
    expect(sent.map(c => [c[0], (c[1] as RequestInit).body])).toEqual([['/api/admin/systems/s1/resync', json({ nonce })]]);
    expect(new Headers((sent[0][1] as RequestInit).headers).get('X-KyIdentity-StepUp')).toBe('grant');
    expect(button('Start the resync of this run')).toBeUndefined();
  });
  it('starts no resync when the confirmation is cancelled', async () => {
    await paste(json(part()));
    requestGrant.mockRejectedValue(new Error('cancelled'));
    await press('Start the resync of this run');
    expect(fetched).not.toHaveBeenCalled();
    expect(words(tree)).not.toContain('Could not start the resync');
    expect(button('Start the resync of this run')!.props.disabled).toBe(false);
  });
  it('asks for the resync of another run, and only of that one', async () => {
    const other = nonce.split('').reverse().join('');
    expect(other).not.toBe(nonce);
    await paste(json(part()));
    fetched.mockImplementation(async () => new Response(json(queued), { status: 200 }));
    await press('Start the resync of this run');
    await press('Back');
    await paste(json(part({ nonce: other })));
    expect(words(tree)).not.toContain('The resync of this run has started');
    expect(button('Start the resync of this run')).toBeDefined();
    await press('Back');
    await paste(json(part({ part: 2, subjects: ids(50) })));
    expect(button('Start the resync of this run')).toBeUndefined();
  });
  it('stays on the request when the confirmation is cancelled', async () => {
    await paste(json({ version: 2, nonce }));
    requestGrant.mockRejectedValue(new Error('cancelled'));
    await press('Sign');
    expect(fetched).not.toHaveBeenCalled();
    expect(button('Sign')!.props.disabled).toBe(false);
  });
});

describe('the menu item', () => {
  const none = () => {};
  const row = (onRecovery?: () => void) => renderToStaticMarkup(<SystemRowActions system={system} onConnection={none} onDeliveries={none} onProvisioning={none} onTest={none} onResync={none} onRecovery={onRecovery} onDelete={none} />);
  it("belongs to KyPost's connection only", () => {
    expect(signsRecovery({ ...system, systemType: 'kypost' }, '')).toBe(true);
    expect(signsRecovery(system, 's1')).toBe(true);
    expect(signsRecovery(system, 's2')).toBe(false);
    expect(signsRecovery(system, '')).toBe(false);
    expect(signsRecovery({ ...system, systemType: 'scim' }, 's1')).toBe(false);
  });
  it('is off, with the reason, where the server always refuses', () => {
    expect(recoveryRefusal(system)).toBe('');
    expect(recoveryRefusal({ ...system, status: 'disabled' })).toBe('connection disabled');
    expect(recoveryRefusal({ ...system, provisioningHold: true })).toBe('held after a restore');
    const html = renderToStaticMarkup(<SystemRowActions system={{ ...system, provisioningHold: true }} onConnection={none} onDeliveries={none} onProvisioning={none} onTest={none} onResync={none} onRecovery={none} onDelete={none} />);
    expect(html).toMatch(/disabled=""[^>]*>(?:<svg[\s\S]*?<\/svg>)?Sign for a recovery: held after a restore/);
  });
  it('is absent for whoever may not sign', () => {
    expect(row()).not.toContain('Sign for a recovery');
    expect(row(none)).toContain('Sign for a recovery');
  });
});

describe('the page', () => {
  const fetched = vi.fn();
  const settle = () => new Promise(resolve => setTimeout(resolve, 0));
  let tree: ReactNode;
  const render = (canSign: boolean) => () => { hooks.beginRender(); tree = (AdminSystems as (p: object) => ReactNode)({ canSign }); hooks.commitEffects(); };
  const record = { id: 'a1', revision: 1, authentication: { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 0, refreshIdle: 0, refreshLifetime: 0 }, authenticationRevision: 1, roleRevision: 1, legacyRoleClaim: false, groupsClaim: false,
    accessMode: 'assigned_only', enabled: true, requestable: false, clientId: 'kypost', clientName: 'Mail', launcherId: '', launcherName: '', systemId: 's1', systemName: 'Mail EU' };
  const open = async (canSign: boolean) => { const draw = render(canSign); hooks.setRerender(draw); draw(); await settle(); await settle(); };
  const row = () => all(tree).find(el => el.type === SystemRowActions)!;
  beforeEach(() => {
    hooks.reset();
    fetched.mockReset().mockImplementation(async (path: string) => new Response(path.startsWith('/api/admin/app-registry')
      ? json({ records: [record], total: 1, limit: 100, offset: 0 }) : json({ systems: [system] })));
    vi.stubGlobal('fetch', fetched); vi.stubGlobal('window', { dispatchEvent: () => true });
  });
  afterEach(() => { hooks.reset(); vi.unstubAllGlobals(); });

  it('offers the signing at the connection of the mail app and opens the dialog for it', async () => {
    await open(true);
    (row().props.onRecovery as () => void)();
    await settle();
    expect(all(tree).find(el => el.type === RecoveryExport)!.props.system).toMatchObject({ id: 's1', name: 'Mail EU' });
  });
  it('offers and asks nothing for somebody who may not sign', async () => {
    await open(false);
    expect(row().props.onRecovery).toBeUndefined();
    expect(fetched.mock.calls.map(c => c[0] as string)).toEqual(['/api/admin/systems']);
  });
  it('shows what did not load, beside what did, and Retry loads both', async () => {
    fetched.mockImplementationOnce(async () => new Response(json({ systems: [system] }))).mockImplementationOnce(async () => new Response(json({ error: 'x', error_description: 'no answer' }), { status: 503 }));
    await open(true);
    const alert = () => all(tree).find(el => el.props.role === 'alert');
    expect(json(alert()!.props.children)).toContain('linked applications');
    expect(row().props.onRecovery).toBeUndefined();
    (all(alert()!.props.children as ReactNode).find(el => el.type === 'button')!.props.onClick as () => void)();
    await settle(); await settle();
    expect(alert()).toBeUndefined();
    expect(row().props.onRecovery).toBeDefined();
  });
});
