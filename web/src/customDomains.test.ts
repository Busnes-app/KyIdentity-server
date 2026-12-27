import { describe, expect, it } from 'vitest';
import { confirmsDomain, parseOrgDomain, parseOrgDomains, parseRecordChecks, parseStaffDomains, recordRows, rotationText, summarize, validCase } from './customDomains';

const T = 1_790_000_000;
const key = (n: number, state: string, more = {}) => ({
  selector: `kc1a${n}`, state, key_generation: n, record_name: `k${n}._domainkey.example.com`, record_type: 'CNAME', record_value: `kc1a${n}.abc.dkim.example.net.`,
  public_key: '', delegation_check: 'ok', key_check: state === 'active' ? 'ok' : 'standby', checked_at: T, created_at: T, ...more,
});
export const wire = (more = {}) => ({
  id: 'd1', domain: 'example.com', display: 'example.com', state: 'verified', record_name: '_kcdx.example.com', record_value: 'kcdx=token', created_at: T, checked_at: T,
  setup: [{ kind: 'mx', name: 'example.com', type: 'MX', value: '10 mx.example.net.' }, { kind: 'spf', name: 'example.com', type: 'TXT', value: 'v=spf1 -all' }, { kind: 'dmarc', name: '_dmarc.example.com', type: 'TXT', value: 'v=DMARC1; p=quarantine' }],
  mail: { signing: 'ready', signing_ready: true, receiving: 'ready', checked_at: T, records: [key(1, 'active'), key(2, 'next'), key(3, 'removable')] }, ...more,
});
const checks = (over: Record<string, string> = {}) => parseRecordChecks({ checked_at: T, checks: [
  ...['ownership', 'mx', 'spf', 'dmarc'].map(kind => ({ kind, status: over[kind] ?? 'ok' })),
  ...[1, 2, 3].map(n => ({ kind: 'dkim', selector: `kc1a${n}`, status: over[`k${n}`] ?? 'ok' })),
] });
const domain = (more = {}) => parseOrgDomain(wire(more));

describe('parsing', () => {
  it('reads times as Unix seconds and refuses a broken row', () => {
    expect(domain({ state: 'releasing', release_at: T })).toMatchObject({ checkedAt: T, releaseAt: T });
    expect(() => parseOrgDomains({ domains: [{ id: 'x' }] })).toThrow();
    expect(() => parseOrgDomain(wire({ state: 'surprise' }))).toThrow();
    expect(() => parseOrgDomains({})).toThrow();
  });
  it('never reads an unknown receiving word as ready', () => {
    expect(domain({ mail: { ...wire().mail, receiving: 'soon' } }).mail?.receiving).toBe('unknown');
  });
  it('reads the staff state', () => {
    const row = { id: 'a', org_id: 'o', org_name: 'Org', domain: 'example.com', display: 'example.com', state: 'pending', created_at: T };
    const s = parseStaffDomains({ enabled: false, domains: [row], reviews: [{ ...row, reason: 'both_proofs_present', seen_at: T, expires_at: T, holders: [{ ...row, id: 'b', state: 'removed' }] }], overrides: [{ id: 'v', org_id: 'o', org_name: 'Org', domain: 'example.com', expires_at: T, in_use: false }] });
    expect(s.reviews[0]).toMatchObject({ seenAt: T, holders: [{ id: 'b', state: 'removed' }] });
    expect(s.overrides[0].expiresAt).toBe(T);
  });
});

describe('summary', () => {
  it('is green only when everything was reported and read', () => {
    expect(summarize(domain(), checks())).toEqual({ badge: 'success', word: 'Receiving and sending', reasons: [] });
    expect(summarize(domain(), null).badge).toBe('warning');
    for (const kind of ['mx', 'dmarc', 'k1']) for (const status of ['missing', 'wrong', 'unknown']) {
      const s = summarize(domain(), checks({ [kind]: status }));
      expect([kind, status, s.badge, s.reasons.length]).toEqual([kind, status, 'warning', 1]);
    }
  });
  it('does not let SPF or an idle key hold sending', () => {
    expect(summarize(domain(), checks({ spf: 'missing', k3: 'missing' })).badge).toBe('success');
  });
  it('never calls a lapsed, pending or releasing domain ready', () => {
    for (const state of ['lapsed', 'pending', 'releasing']) expect(summarize(domain({ state }), checks()).badge).not.toBe('success');
    expect(summarize(domain({ state: 'lapsed' }), checks()).word).toBe('Receiving only');
  });
  it('says why sending is off', () => {
    expect(summarize(domain({ mail: undefined }), checks()).reasons[0]).toContain('being prepared');
    expect(summarize(domain({ mail: { ...wire().mail, signing: 'key_unavailable', signing_ready: false } }), checks()).reasons[0]).toContain('sending is paused');
  });
});

describe('records', () => {
  it('shows only the ownership record until the domain is proven', () => {
    for (const state of ['pending', 'releasing']) expect(recordRows(domain({ state }), null).map(r => r.kind)).toEqual(['ownership']);
    expect(recordRows(domain({ state: 'pending', checked_at: T }), null)[0].word).toBe('Not found yet');
    expect(recordRows(domain({ state: 'pending', checked_at: undefined }), null)[0].word).toBe('Not checked yet');
  });
  it('shows three signing keys and one of each other record', () => {
    expect(recordRows(domain(), checks()).map(r => r.key)).toEqual(['ownership', 'mx', 'dkim-kc1a1', 'dkim-kc1a2', 'dkim-kc1a3', 'spf', 'dmarc']);
  });
  it('gives nothing a green badge before it was looked at', () => {
    expect(recordRows(domain(), null).filter(r => r.badge).map(r => r.kind)).toEqual(['ownership']);
    expect(recordRows(domain({ state: 'lapsed' }), null).some(r => r.badge)).toBe(false);
  });
  it('matches each key to its own check', () => {
    expect(recordRows(domain(), checks({ k2: 'wrong' })).filter(r => r.kind === 'dkim').map(r => r.word)).toEqual(['OK', 'Wrong value', 'OK']);
  });
});

it('tells where a new signing key stands', () => {
  expect(rotationText(domain().mail)).toContain('being published');
  const mail = (more: object) => domain({ mail: { ...wire().mail, records: [key(1, 'active')], ...more } }).mail;
  expect(rotationText(mail({ rotation: { status: 'open', requested_at: T } }))).toContain('requested');
  expect(rotationText(mail({}))).toBeUndefined();
});

it('confirms a removal only with this exact name', () => {
  const d = { domain: 'xn--bcher-kva.example', display: 'bücher.example' };
  for (const ok of ['bücher.example', ' BÜCHER.example. ', 'xn--bcher-kva.example']) expect(confirmsDomain(ok, d)).toBe(true);
  for (const no of ['', '.', 'bucher.example', 'mail.bücher.example']) expect(confirmsDomain(no, d)).toBe(false);
});

it('accepts only a case number as reference', () => {
  for (const ok of ['CASE-12', '#4/2']) expect(validCase(ok)).toBe(true);
  for (const no of ['', 'abc', 'case 12', 'a@b.c1', '1'.repeat(41)]) expect(validCase(no)).toBe(false);
});
