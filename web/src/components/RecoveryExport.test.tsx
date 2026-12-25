import { isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const hooks = await vi.hoisted(async () => (await import('../hookHarness')).hookHarness());
const { requestGrant, fetchCSRF } = vi.hoisted(() => ({ requestGrant: vi.fn(), fetchCSRF: vi.fn() }));
vi.mock('react', async () => ({ ...await vi.importActual<typeof import('react')>('react'), useState: hooks.useState, useRef: hooks.useRef, useEffect: hooks.useEffect }));
vi.mock('../api', async () => ({ ...await vi.importActual<typeof import('../api')>('../api'), fetchCSRF }));
vi.mock('./StepUpPrompt', async () => ({ ...await vi.importActual<typeof import('./StepUpPrompt')>('./StepUpPrompt'), useStepUp: () => ({ requestGrant, stepUpPrompt: null }) }));

import { exportRecovery, parseRecoveryRequest } from '../recoveryExport';
import { signsRecovery, SystemRowActions } from './AdminSystems';
import { RecoveryExport } from './RecoveryExport';
import type { PairedSystem } from '../types';

const nonce = 'ab'.repeat(32);
const ids = (n: number, from = 0) => Array.from({ length: n }, (_, i) => `person-${String(i + from).padStart(5, '0')}`);
const part = (over: Record<string, unknown> = {}) => ({ version: 2, nonce, part: 1, parts: 2, setCount: 1050, setSha256: 'cd'.repeat(32), subjects: ids(1000), ...over });
const json = JSON.stringify;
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
  it('is refused when it names another connection', () => expect(() => parseRecoveryRequest(json({ systemId: 's2', nonce, subjects: ['a'] }), 's1')).toThrow('another connection'));
});

const issuedAt = '2026-12-25T00:00:00Z';
/** The server's answer to a request; bytes is what it signed. */
function answer(type: string, id: string, bytes: Uint8Array | string, status = 200) {
  return new Response(bytes as BodyInit, { status, headers: { 'X-KySignOn-Signature': 'v1=sig', 'X-KySignOn-Timestamp': issuedAt, 'X-KySignOn-Event-Type': type, 'X-KySignOn-Event-ID': id } });
}

describe('the signed export', () => {
  const fetched = vi.fn();
  beforeEach(() => { fetched.mockReset(); fetchCSRF.mockReset().mockResolvedValue('csrf'); vi.stubGlobal('fetch', fetched); });
  afterEach(() => { vi.unstubAllGlobals(); });

  it('sends the pasted text and keeps the exact bytes of a large part', async () => {
    const body = json({ issuedAt, expiresAt: '2026-12-25T01:00:00Z', subjects: ids(1000).map(id => ({ id, name: 'Zoë 雪 '.repeat(500) })) }) + '\n ';
    const bytes = new TextEncoder().encode(body);
    expect(bytes.length).toBeGreaterThan(4 << 20);
    const text = `{ "nonce":"${nonce}",${json(part()).slice(1).replace(`"nonce":"${nonce}",`, '')}`; // spelled differently from what we would write
    fetched.mockResolvedValue(answer('recovery.evidence.part', `${nonce}.1`, bytes));
    const got = await exportRecovery('/x', parseRecoveryRequest(text, 's1'), 'grant');
    expect(fetched).toHaveBeenCalledTimes(1);
    expect(fetched.mock.calls[0][1]).toMatchObject({ method: 'POST', body: text, headers: { 'X-CSRF-Token': 'csrf', 'X-KyIdentity-StepUp': 'grant' } });
    const sent = JSON.parse(got.text) as Record<string, string>;
    expect(Object.keys(sent)).toEqual(['bodyBase64', 'signature', 'timestamp', 'eventType', 'eventId']);
    expect(Buffer.from(sent.bodyBase64, 'base64').equals(Buffer.from(bytes))).toBe(true);
    expect(got.validFor).toBe(3600_000);
  });
  it('gives a release statement five minutes', async () => {
    fetched.mockResolvedValue(answer('recovery.release', `${nonce}.release`, json({ issuedAt })));
    expect((await exportRecovery('/x', parseRecoveryRequest(json({ version: 2, nonce }), 's1'), 'grant')).validFor).toBe(300_000);
  });
  it('refuses an answer to another request, and says why the server refused one', async () => {
    const request = parseRecoveryRequest(json({ version: 2, nonce }), 's1');
    fetched.mockResolvedValueOnce(answer('recovery.release', `${'00'.repeat(32)}.release`, json({ issuedAt })));
    await expect(exportRecovery('/x', request, 'grant')).rejects.toThrow('another request');
    fetched.mockResolvedValueOnce(answer('', '', json({ error: 'recovery_evidence_unavailable', error_description: 'Review pairing first' }), 409));
    await expect(exportRecovery('/x', request, 'grant')).rejects.toThrow('Review pairing first');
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
    fetched.mockReset(); fetchCSRF.mockReset().mockResolvedValue('csrf'); requestGrant.mockReset().mockResolvedValue('grant');
    vi.stubGlobal('fetch', fetched);
    render();
  });
  afterEach(() => { hooks.reset(); vi.unstubAllGlobals(); vi.useRealTimers(); });

  it('asks for no confirmation while the request is wrong', async () => {
    await paste(json(part({ part: 9 })));
    expect(words(tree)).toContain('damaged or incomplete');
    expect(button('Sign')).toBeUndefined();
    expect(requestGrant).not.toHaveBeenCalled();
  });
  it('shows what is signed, then confirms exactly that operation once', async () => {
    await paste(json(part()));
    const shown = words(tree);
    for (const text of ['Mail EU', 'https://mail.example.com/api/sync/events', 'part 1 of 2', '1,000 people in this part', '1,050 people in all parts', nonce]) expect(shown).toContain(text);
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
  it('is absent for whoever may not sign', () => {
    expect(row()).not.toContain('Sign for a recovery');
    expect(row(none)).toContain('Sign for a recovery');
  });
});
