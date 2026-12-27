// Hosted custom email domains: what the server says about a domain, in the page's words.
// Contract: docs/SUITE-DIRECTORY.md, "Custom email domains".
import { isRecord } from './api';

export type Badge = 'success' | 'warning' | 'danger';
export type CheckStatus = 'ok' | 'missing' | 'wrong' | 'conflict' | 'weak' | 'invalid' | 'unknown';
export type RecordKind = 'ownership' | 'mx' | 'dkim' | 'spf' | 'dmarc';

export interface SetupRecord { kind: 'mx' | 'spf' | 'dmarc'; name: string; type: string; value: string }
export interface KeyRecord {
  selector: string; state: 'active' | 'next' | 'retiring' | 'removable';
  name: string; type: string; value: string;
  delegationCheck: string; keyCheck: string; keepPublishedUntil?: number;
}
export interface DomainMail {
  signing: string; signingReady: boolean; receiving: 'unknown' | 'not_ready' | 'ready';
  records: KeyRecord[]; rotation?: 'open' | 'started' | 'already_running' | 'refused' | 'ended';
}
export interface OrgDomain {
  id: string; domain: string; display: string;
  state: 'pending' | 'verified' | 'lapsed' | 'releasing';
  recordName: string; recordValue: string;
  /** Unix seconds, like every time here. */
  expiresAt?: number; checkedAt?: number; releaseAt?: number;
  setup: SetupRecord[]; mail?: DomainMail;
}
export interface RecordCheck {
  kind: RecordKind; selector?: string; status: CheckStatus;
  found: string[]; warning?: string; suggestion?: string;
}

const fail = (what: string): never => { throw new Error(`Unexpected ${what}`); };
const text = (o: Record<string, unknown>, key: string): string => {
  const value = o[key];
  return typeof value === 'string' && value !== '' ? value : fail(`domain field ${key}`);
};
const optional = (o: Record<string, unknown>, key: string) => {
  const value = o[key];
  return typeof value === 'string' && value !== '' ? value : undefined;
};
const time = (o: Record<string, unknown>, key: string) => {
  const value = o[key];
  return typeof value === 'number' && value > 0 ? value : undefined;
};
const oneOf = <T extends string>(value: unknown, allowed: readonly T[], what: string): T =>
  allowed.includes(value as T) ? value as T : fail(what);
const rows = <T>(value: unknown, parse: (o: Record<string, unknown>) => T): T[] => {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) return fail('domain list');
  return value.map(item => isRecord(item) ? parse(item) : fail('domain entry'));
};

function parseMail(value: unknown): DomainMail | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isRecord(value)) return fail('mail status');
  const rotation = isRecord(value.rotation) ? value.rotation.status : undefined;
  return {
    signing: optional(value, 'signing') ?? 'unknown',
    signingReady: value.signing_ready === true,
    // An unrecognised word never reads as ready.
    receiving: value.receiving === 'ready' || value.receiving === 'not_ready' ? value.receiving : 'unknown',
    records: rows(value.records, o => ({
      selector: text(o, 'selector'),
      state: oneOf(o.state, ['active', 'next', 'retiring', 'removable'], 'key state'),
      name: text(o, 'record_name'), type: text(o, 'record_type'), value: text(o, 'record_value'),
      delegationCheck: optional(o, 'delegation_check') ?? 'unknown',
      keyCheck: optional(o, 'key_check') ?? 'unknown',
      keepPublishedUntil: time(o, 'keep_published_until'),
    })),
    rotation: rotation === undefined ? undefined
      : oneOf(rotation, ['open', 'started', 'already_running', 'refused', 'ended'], 'key request'),
  };
}

export function parseOrgDomain(value: unknown): OrgDomain {
  if (!isRecord(value)) return fail('domain');
  return {
    id: text(value, 'id'), domain: text(value, 'domain'), display: optional(value, 'display') ?? text(value, 'domain'),
    state: oneOf(value.state, ['pending', 'verified', 'lapsed', 'releasing'], 'domain state'),
    recordName: text(value, 'record_name'), recordValue: text(value, 'record_value'),
    expiresAt: time(value, 'expires_at'), checkedAt: time(value, 'checked_at'), releaseAt: time(value, 'release_at'),
    setup: rows(value.setup, o => ({
      kind: oneOf(o.kind, ['mx', 'spf', 'dmarc'], 'record kind'), name: text(o, 'name'), type: text(o, 'type'), value: text(o, 'value'),
    })),
    mail: parseMail(value.mail),
  };
}

export function parseOrgDomains(value: unknown): OrgDomain[] {
  if (!isRecord(value) || !Array.isArray(value.domains)) return fail('domain list');
  return value.domains.map(parseOrgDomain);
}

const STATUSES = ['ok', 'missing', 'wrong', 'conflict', 'weak', 'invalid', 'unknown'] as const;

export function parseRecordChecks(value: unknown): RecordCheck[] {
  if (!isRecord(value) || !Array.isArray(value.checks)) return fail('record check');
  return rows(value.checks, o => ({
    kind: oneOf(o.kind, ['ownership', 'dkim', 'mx', 'spf', 'dmarc'], 'record kind'),
    selector: optional(o, 'selector'),
    status: oneOf(o.status, STATUSES, 'record status'),
    found: Array.isArray(o.found) ? o.found.filter((f): f is string => typeof f === 'string') : [],
    warning: optional(o, 'warning'), suggestion: optional(o, 'suggestion'),
  }));
}

/** One record the holder publishes, with what the last look at DNS found. */
export interface RecordRow {
  key: string; kind: RecordKind; title: string; purpose: string;
  type: string; name: string; value: string;
  badge?: Badge; word: string; note?: string; found: string[]; suggestion?: string;
}

const WORDS: Record<CheckStatus, [Badge, string]> = {
  ok: ['success', 'OK'],
  missing: ['warning', 'Missing'],
  wrong: ['danger', 'Wrong value'],
  conflict: ['danger', 'Conflict'],
  weak: ['danger', 'Policy too weak'],
  invalid: ['danger', 'Invalid'],
  unknown: ['warning', 'Couldn’t check'],
};

const NOTES: Partial<Record<RecordKind, Partial<Record<CheckStatus, string>>>> = {
  ownership: { conflict: 'More than one _kcdx value is published. Keep only the one shown here.' },
  mx: { conflict: 'Another mail server comes first, so mail still goes there. Remove it when you are ready to move.' },
  spf: { conflict: 'A domain may have only one SPF record. Merge them into one.' },
  dmarc: {
    weak: 'The policy must be quarantine or reject, for all of your mail.',
    conflict: 'A domain may have only one DMARC record. Remove the extra one.',
  },
};

export const day = (seconds: number) => new Date(seconds * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' });

/** What an unused, active or old signing key slot is waiting for. */
function keyNote(key: KeyRecord): string | undefined {
  if (key.state === 'retiring') return key.keepPublishedUntil ? `Keeping the old key until ${day(key.keepPublishedUntil)}. Leave this record in place.` : 'Keeping the old key for now. Leave this record in place.';
  if (key.keyCheck === 'standby') return 'Standby: ready for the next signing key.';
  return undefined;
}

/**
 * The records to publish. While a domain is unproven only the ownership record matters, so
 * the others wait: publishing an MX for a domain nobody has proven would lose its mail.
 */
export function recordRows(d: OrgDomain, checks: RecordCheck[] | null): RecordRow[] {
  const row = (base: Omit<RecordRow, 'word' | 'badge' | 'found'>, selector?: string): RecordRow => {
    const check = checks?.find(c => c.kind === base.kind && (selector === undefined || c.selector === selector));
    if (!check) return { ...base, word: 'Not checked yet', found: [] };
    const [badge, word] = WORDS[check.status];
    const other = check.warning === 'other_mx' ? 'Other mail servers are listed too. Remove them once your mail has moved.' : undefined;
    return { ...base, badge, word, note: NOTES[base.kind]?.[check.status] ?? other ?? base.note, found: check.status === 'ok' ? [] : check.found, suggestion: check.suggestion };
  };
  const ownership = row({ key: 'ownership', kind: 'ownership', title: 'Ownership', purpose: 'Proves the domain is yours. Keep it published.', type: 'TXT', name: d.recordName, value: d.recordValue });
  if (!checks && d.state === 'verified') Object.assign(ownership, { badge: 'success', word: 'OK' });
  // A check that finds the record verifies the domain, so a checked pending one has not been found.
  if (!checks && d.state === 'pending' && d.checkedAt) Object.assign(ownership, { badge: 'warning', word: 'Not found yet' });
  if (d.state === 'pending' || d.state === 'releasing') return [ownership];
  const setup = (kind: SetupRecord['kind'], title: string, purpose: string) => d.setup.filter(s => s.kind === kind)
    .map(s => row({ key: kind, kind, title, purpose, type: s.type, name: s.name, value: s.value }));
  return [
    ownership,
    ...setup('mx', 'Receiving mail', 'Sends mail for this domain to us.'),
    ...(d.mail?.records ?? []).map((k, i) => row({
      key: `dkim-${k.selector}`, kind: 'dkim', title: `Signing key ${i + 1}`,
      purpose: 'Lets other mail services check that your mail is really from you.',
      type: k.type, name: k.name, value: k.value, note: keyNote(k),
    }, k.selector)),
    ...setup('spf', 'Allowed senders (SPF)', 'Recommended. If you already have an SPF record, add our part to it instead of making a second one.'),
    ...setup('dmarc', 'Policy (DMARC)', 'Tells other mail services what to do with mail that pretends to be from you.'),
  ];
}

export interface Summary { badge: Badge; word: string; reasons: string[] }

const SIGNING: Record<string, string> = {
  not_reported: 'Your signing keys are still being prepared.',
  preparing: 'Your signing keys are still being prepared.',
  unknown: 'We couldn’t check your signing keys.',
  held: 'Sending is on hold for now.',
  awaiting_dns: 'The signing key records are not all visible yet.',
  key_unavailable: 'The signing key is unavailable, so sending is paused.',
};

/** What works now, with every reason why something does not. Only reported facts read as ready. */
export function summarize(d: OrgDomain, checks: RecordCheck[] | null): Summary {
  if (d.state === 'pending') return { badge: 'warning', word: 'Not verified', reasons: ['If this domain is yours, make sure the only _kcdx value in your DNS is the one shown here.'] };
  if (d.state === 'releasing') return { badge: 'danger', word: 'Leaving your account', reasons: [`Another account proved it controls this domain, and your ownership record is gone. Mail for it has stopped${d.releaseAt ? ` and it leaves your account on ${day(d.releaseAt)}` : ''}. If this is a mistake, put your record back and contact support now.`] };
  const reasons: string[] = [];
  if (d.state === 'lapsed') reasons.push('We can no longer find the ownership record, so sending is paused. Put it back, then check again.');
  if (!d.mail) reasons.push(SIGNING.not_reported);
  else if (!d.mail.signingReady) reasons.push(SIGNING[d.mail.signing] ?? SIGNING.unknown);
  const active = d.mail?.records.filter(k => k.state === 'active').map(k => k.selector) ?? [];
  if (d.mail?.signingReady && checks?.some(c => c.kind === 'dkim' && active.includes(c.selector ?? '') && c.status !== 'ok')) reasons.push(SIGNING.awaiting_dns);
  const dmarc = checks?.find(c => c.kind === 'dmarc');
  if (!dmarc || dmarc.status === 'unknown') reasons.push('We couldn’t check the DMARC policy yet.');
  else if (dmarc.status !== 'ok') reasons.push('The DMARC policy needs attention.');
  const sends = reasons.length === 0;
  // Our servers must accept the domain and the world must send its mail there.
  const mx = checks?.find(c => c.kind === 'mx');
  const receives = d.mail?.receiving === 'ready' && mx?.status === 'ok';
  if (d.mail?.receiving === 'not_ready') reasons.push('Our mail servers are not ready to receive for this domain yet.');
  else if (d.mail?.receiving !== 'ready' || !mx || mx.status === 'unknown') reasons.push('We couldn’t check yet whether this domain receives mail.');
  else if (!receives) reasons.push('The record for receiving mail needs attention.');
  if (sends && receives) return { badge: 'success', word: 'Receiving and sending', reasons };
  if (receives) return { badge: 'warning', word: 'Receiving only', reasons };
  if (sends) return { badge: 'warning', word: 'Sending only', reasons };
  return { badge: 'warning', word: d.state === 'lapsed' ? 'Ownership record missing' : 'Setting up', reasons };
}

/** Where a change of signing key stands, or nothing when none is under way. */
export function rotationText(mail?: DomainMail): string | undefined {
  if (!mail) return undefined;
  if (mail.rotation === 'open') return 'A new signing key has been requested.';
  const next = mail.records.find(k => k.state === 'next');
  if (next) return next.keyCheck === 'ok' ? 'New signing key: waiting for DNS caches, then it takes over.' : 'New signing key: being published.';
  if (mail.rotation === 'refused') return 'The last request for a new signing key could not be carried out. You can ask again.';
  return undefined;
}

/** The typed name confirms only this exact domain, as shown or in its DNS form. */
export function confirmsDomain(typed: string, d: Pick<OrgDomain, 'domain' | 'display'>): boolean {
  const name = typed.trim().toLowerCase().replace(/\.$/, '');
  return name !== '' && (name === d.domain.toLowerCase() || name === d.display.toLowerCase());
}

export interface StaffDomain {
  id: string; orgId: string; orgName: string; domain: string; display: string; state: string; createdAt?: number; checkedAt?: number;
}
export interface StaffReview extends StaffDomain { reason: string; seenAt?: number; holders: StaffDomain[] }
export interface StaffOverride { id: string; orgId: string; orgName: string; domain: string; expiresAt?: number; inUse: boolean }
export interface StaffDomains { enabled: boolean; domains: StaffDomain[]; reviews: StaffReview[]; overrides: StaffOverride[] }

const parseStaffDomain = (o: Record<string, unknown>): StaffDomain => ({
  id: text(o, 'id'), orgId: text(o, 'org_id'), orgName: optional(o, 'org_name') ?? text(o, 'org_id'),
  domain: text(o, 'domain'), display: optional(o, 'display') ?? text(o, 'domain'),
  state: text(o, 'state'), createdAt: time(o, 'created_at'), checkedAt: time(o, 'checked_at'),
});

export function parseStaffDomains(value: unknown): StaffDomains {
  if (!isRecord(value) || typeof value.enabled !== 'boolean') return fail('staff domain list');
  return {
    enabled: value.enabled,
    domains: rows(value.domains, parseStaffDomain),
    reviews: rows(value.reviews, o => ({ ...parseStaffDomain(o), reason: text(o, 'reason'), seenAt: time(o, 'seen_at'), holders: rows(o.holders, parseStaffDomain) })),
    overrides: rows(value.overrides, o => ({
      id: text(o, 'id'), orgId: text(o, 'org_id'), orgName: optional(o, 'org_name') ?? text(o, 'org_id'),
      domain: text(o, 'domain'), expiresAt: time(o, 'expires_at'), inUse: o.in_use === true,
    })),
  };
}

export function parseEnabled(value: unknown): boolean {
  return isRecord(value) && typeof value.enabled === 'boolean' ? value.enabled : fail('domain setting');
}

export const reviewReason = (reason: string) => reason === 'both_proofs_present' ? 'Both organisations have published their proof.'
  : reason === 'subdomain_held' ? 'This organisation has proven the parent domain, but another one holds a name below it.'
  : 'Needs a decision by staff.';

/** The server's rule: a case number, never a sentence or a name. */
export const validCase = (value: string) => /^[A-Za-z0-9#/-]{1,40}$/.test(value) && /\d/.test(value);
