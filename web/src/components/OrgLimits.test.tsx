import { describe, expect, it } from 'vitest';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { blockPrompt, OrgBlockBox } from './OrgBlock';
import { parseOrgLimits, RestoreHoldBox } from './OrgLimits';
import {
  HolderExportLink,
  orgExportFilename,
  orgExportUrl,
  parseOrgExportContinuation,
  parseOrgExportStatus,
} from './EraseAccount';

const limits = { name: 'Example Ltd', block: null, max_seats: 3, seats_used: 2, storage_bytes: 1073741824, storage_per_seat_bytes: 0, pool_bytes: 1073741824, used_bytes: 100, revision: 1, org_revision: 2, plan: 'team', status: 'active', status_reason: '', delete_after: 0, restore_hold: '', last_sign_in: '', can_open: false, storage_usage: { kydrive: { used_bytes: 100, reported_at: 1000 } } };
describe('organisation limits and directory export', () => {
  it('accepts exact reported usage and rejects malformed limits at the boundary', () => {
    expect(parseOrgLimits(limits)).toEqual(limits);
    for (const bad of [null, {}, { ...limits, max_seats: NaN }, { ...limits, org_revision: -1 }, { ...limits, used_bytes: -1 }, { ...limits, storage_usage: { kydrive: { used_bytes: '100', reported_at: 1000 } } }]) expect(() => parseOrgLimits(bad)).toThrow();
  });
  it('lets staff open or keep closed what a restore holds, with the facts of the backup', () => {
    const box = (over: object) => renderToStaticMarkup(createElement(RestoreHoldBox, {
      data: { ...parseOrgLimits(limits), restore_hold: 'r1', status: 'suspended', status_reason: 'restore_reconciliation', ...over }, busy: false, onDecide: () => {},
    }));
    const open = box({ last_sign_in: '2026-12-01T08:00:00Z', can_open: true });
    expect(open).not.toContain('Open it only if');
    expect(open).toContain('Plan: team');
    expect(open).toContain('In the backup: active');
    expect(open).toContain('Last sign-in: ' + new Date('2026-12-01T08:00:00Z').toLocaleString());
    expect(open).toContain('>Open</button>');
    expect(open).toMatch(/<button[^>]*disabled=""[^>]*>Keep closed<\/button>/); // no reason chosen yet
    for (const [reason, text] of [['payment', 'open payment'], ['abuse', 'abuse'], ['operator', 'our own decision']]) {
      const closed = box({ status_reason: reason, can_open: false });
      expect(closed).toContain(`In the backup: suspended: ${text}`);
      expect(closed).toContain('Last sign-in: none in the activity log');
      expect(closed).not.toContain('>Open</button>');
      expect(closed).toContain(`<option value="${reason}" selected="">`);
      expect(closed.includes('<option value="payment"')).toBe(reason === 'payment');
    }
    const unpaid = box({ status_reason: 'payment', can_open: true });
    expect(unpaid).toMatch(/In the backup this organisation was unpaid\. Open it only if billing shows it as paid now\..*>Open<\/button>/s);
    expect(unpaid).toContain('<option value="payment" selected="">');
    const dueByBilling = box({ status: 'deletion_scheduled', status_reason: '', delete_after: 1900000000, can_open: true });
    expect(dueByBilling).toMatch(/was due for deletion\. Open it only if billing shows it as paid now\. That takes the deletion back\..*>Open<\/button>.*End the hold, keep the deletion/s);
    const due = box({ status: 'deletion_scheduled', status_reason: 'payment', delete_after: 1900000000 });
    expect(due).toContain('scheduled for deletion on ' + new Date(1900000000000).toLocaleDateString());
    expect(due.match(/<button/g)).toHaveLength(1);
    expect(due).toContain('End the hold, keep the deletion');
    expect(box({ restore_hold: '' })).toBe('');
    const { restore_hold: _hold, last_sign_in: _last, delete_after: _after, can_open: _open, block: _block, ...bare } = limits;
    expect(parseOrgLimits(bare)).toEqual(limits);
    for (const bad of [{ restore_hold: 1 }, { last_sign_in: 1 }, { can_open: 'yes' }, { delete_after: 'soon' }, { plan: undefined }, { name: 1 }, { block: 'x' }, { block: { category: 'spam', note: 'x' } }]) expect(() => parseOrgLimits({ ...limits, ...bad })).toThrow();
  });
  it('blocks an organisation for abuse and lifts the block, naming it and what happens', () => {
    const box = (over: object) => renderToStaticMarkup(createElement(OrgBlockBox, { data: { ...parseOrgLimits(limits), ...over }, busy: false, onRequest: () => {} }));
    for (const reason of ['', 'payment']) {
      const open = box({ status: reason ? 'suspended' : 'active', status_reason: reason });
      expect(open).toContain('Nothing is deleted, and phones keep their data. Payments go on; stop them in Paddle if needed.');
      expect(open).toContain('within about a minute');
      expect(open).toContain('No names or addresses.');
      expect(open).toMatch(/<input[^>]*required=""[^>]*maxLength="200"/);
      expect(open).toMatch(/<button[^>]*disabled=""[^>]*>Block for abuse<\/button>/); // nothing chosen yet
      expect(open.match(/<option/g)).toHaveLength(5);
    }
    expect(box({ status: 'deletion_scheduled', delete_after: 4000000000 })).toContain('The deletion date stays, and members can no longer export.');
    const blocked = box({ status: 'suspended', status_reason: 'abuse', block: { category: 'spam', note: 'Many reports', at: 1900000000 } });
    expect(blocked).toContain(`Last block by staff on ${new Date(1900000000000).toLocaleDateString()}: Spam. Many reports`);
    expect(blocked).toMatch(/>Open<\/button>.*>Keep closed, open payment<\/button>/s);
    expect(box({ status: 'suspended', status_reason: 'operator' })).toContain('Closed by our own decision.');
    const due = box({ status: 'deletion_scheduled', status_reason: 'abuse', delete_after: 4000000000 });
    expect(due.match(/<button/g)).toHaveLength(1);
    expect(due).toContain('members can export until then');
    const over = box({ status: 'deletion_scheduled', status_reason: 'abuse', delete_after: 1000000000 });
    expect(over).toContain('nothing left to open');
    expect(over).not.toContain('<button');
    for (const none of [{ status: 'deleted' }, { status: 'suspended', status_reason: 'abuse', restore_hold: 'r1' }]) expect(box(none)).toBe('');
    expect(blockPrompt('Example Ltd', { category: 'spam', note: 'x' })).toMatch(/^Block Example Ltd for abuse\? Members can’t sign in\./);
    expect(blockPrompt('Example Ltd', { status: 'active' })).toContain('Open Example Ltd?');
    expect(blockPrompt('Example Ltd', { status: 'suspended' })).toContain('open payment');
    expect(blockPrompt('Example Ltd', { status: 'deletion_scheduled' })).toContain('moves to 7 days ahead');
  });
  it('shows a dated deletion banner and directory download, separate from app content', () => {
    expect(parseOrgExportStatus({ deleteAfter: 1900000000 })).toBe(1900000000);
    for (const v of [{}, { deleteAfter: 'tomorrow' }, { deleteAfter: 0 }]) expect(() => parseOrgExportStatus(v)).toThrow();
    const html = renderToStaticMarkup(createElement(HolderExportLink, { deadline: 1900000000 }));
    expect(html).toContain('scheduled for deletion on');
    expect(html).toContain('Download organisation directory (JSON)');
    expect(html).toContain('App content is exported from each app separately');
  });
  it('parses partial export continuation metadata and renders next audit page action', () => {
    expect(parseOrgExportContinuation({ org: { id: 'o1' } })).toEqual({ kind: 'complete' });
    expect(parseOrgExportContinuation({ partial: true, truncated: { audit: { limit: 50000, offset: 0, next_offset: 50000 } } })).toEqual({
      kind: 'partial',
      truncatedSections: ['audit'],
      nextAuditOffset: 50000,
    });
    expect(parseOrgExportContinuation({ partial: true, truncated: { members: { limit: 50000 } } })).toEqual({
      kind: 'partial',
      truncatedSections: ['members'],
      nextAuditOffset: null,
    });
    expect(() => parseOrgExportContinuation(null)).toThrow();
    expect(orgExportUrl(0)).toBe('/api/user/org-export');
    expect(orgExportUrl(50000)).toBe('/api/user/org-export?audit_offset=50000');
    expect(orgExportFilename(0)).toBe('organisation.json');
    expect(orgExportFilename(50000)).toBe('organisation-audit-from-50000.json');

    const partialHtml = renderToStaticMarkup(createElement(HolderExportLink, {
      deadline: 1900000000,
      initialContinuation: { kind: 'partial', truncatedSections: ['audit'], nextAuditOffset: 50000 },
    }));
    expect(partialHtml).toContain('Partial export saved');
    expect(partialHtml).toContain('Download next audit page (from event 50000)');
    expect(partialHtml).toContain('audit');
  });
});
