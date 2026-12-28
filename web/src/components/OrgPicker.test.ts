import { createElement, type ComponentProps } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { ApiError } from '../api';
import { CurrentOrg, initialOrg, loadRestoreHolds, NotStaff, OrgPickerView, OrgSummary, parseRestoreHolds, parseStaffOrgs, RestoreHoldsNotice, type StaffOrg } from './OrgPicker';

const staff: StaffOrg = { id: 's', name: 'Staff', kind: 'staff', status: 'active', billingRef: '', seatsUsed: 1, maxSeats: 0 };

describe('org picker', () => {
  it('starts in the first org the finder answers', async () => {
    expect(await initialOrg(() => Promise.resolve([staff]))).toEqual({ org: staff, error: null });
  });

  // The admin pages wait for a selection; no failure may leave them waiting for ever.
  it('leaves no selection, and the pages free, when there is none to make', async () => {
    expect(await initialOrg(() => Promise.reject(new ApiError(404, { error: 'not_found' })))).toEqual({ org: null, error: null });
    expect(await initialOrg(() => Promise.reject(new ApiError(403, { error: 'forbidden' })))).toEqual({ org: null, error: 'forbidden', denied: true });
    expect(await initialOrg(() => Promise.reject(new Error('offline')))).toEqual({ org: null, error: 'offline' });
    expect(await initialOrg(() => Promise.resolve([]))).toEqual({ org: null, error: 'No staff organisation found.' });
  });

  it('keeps search and selectable results visible after a failed first lookup', async () => {
    const { org, error } = await initialOrg(() => Promise.reject(new Error('offline')));
    const render = (state: Pick<ComponentProps<typeof OrgPickerView>, 'found' | 'busy' | 'error'>) =>
      renderToStaticMarkup(createElement(OrgPickerView, {
        current: org, query: 'staff', onQuery: () => {}, onSearch: () => {}, onSelect: () => {}, ...state,
      }));

    expect(render({ found: null, busy: false, error })).toContain('offline');
    expect(render({ found: null, busy: true, error: null })).toContain('Find an organisation');
    expect(render({ found: [staff], busy: false, error: null })).toMatch(/<button[^>]+class="secondary-btn">Work in this org<\/button>/);
    expect(render({ found: [], busy: false, error: null })).toContain('No organisation matches.');
    expect(render({ found: null, busy: false, error: null })).toBe('');
  });

  it('lists what a restore still holds, and nothing when nothing is held', async () => {
    const org = (id: string, status: string, status_reason: string) => ({ id, name: `Org ${id}`, status, status_reason });
    const answer = { restore_generation: 'r1', held: 7, unknown: 0, unknown_orgs: [], orgs: [
      org('a', 'suspended', 'restore_reconciliation'), org('b', 'suspended', 'payment'), org('c', 'deletion_scheduled', 'payment'), org('d', 'suspended', 'abuse'),
    ] };
    const holds = parseRestoreHolds(answer);
    const html = renderToStaticMarkup(createElement(RestoreHoldsNotice, { holds, error: null }));
    expect(html).toContain('7 organisations are held after a restore');
    expect(html).toContain('First 4 of 7');
    expect(html).toMatch(/Org a <code>a<\/code>: active in the backup/);
    expect(html).toMatch(/Org b <code>b<\/code>: suspended: open payment in the backup/);
    expect(html).toMatch(/Org c <code>c<\/code>: scheduled for deletion in the backup/);
    expect(html).not.toContain('<button');

    expect(renderToStaticMarkup(createElement(RestoreHoldsNotice, { holds: { held: 0, orgs: [], unknown: 0, unknownOrgs: [] }, error: null }))).toBe('');
    expect(await loadRestoreHolds(() => Promise.reject(new ApiError(404, { error: 'not_found' })))).toEqual({ holds: null, error: null });
    const failed = await loadRestoreHolds(() => Promise.reject(new Error('offline')));
    expect(renderToStaticMarkup(createElement(RestoreHoldsNotice, failed))).toContain('offline');
    expect(html).not.toContain('Apps report');

    // Also when nothing is held any more.
    const lost = { id: 'x', app: 'KyDrive', used_bytes: 5, first_seen: 1, last_seen: 2 };
    const missing = (unknown: number) => renderToStaticMarkup(createElement(RestoreHoldsNotice, { holds: parseRestoreHolds({ ...answer, held: 0, orgs: [], unknown, unknown_orgs: [lost] }), error: null }));
    expect(missing(1)).toContain('Apps report 1 organisation this server');
    expect(missing(1)).toContain('<code>x</code> · KyDrive: 5 bytes');
    expect(missing(1)).not.toContain('held after a restore');
    expect(missing(9)).toContain('Only the first 1 reports are shown.');
    for (const bad of [null, {}, { ...answer, orgs: [{ id: 'a' }] }, { ...answer, unknown_orgs: [{ ...lost, used_bytes: '5' }] }]) expect(() => parseRestoreHolds(bad)).toThrow();
  });

  it('says plainly on a hosted server who the pages are for and which organisation they show', () => {
    expect(renderToStaticMarkup(createElement(NotStaff))).toMatch(/role="alert".*Ask a staff administrator for access/);
    const current = (org: StaffOrg | null, error: string | null) => renderToStaticMarkup(createElement(CurrentOrg, { org, error, onChange: () => {} }));
    expect(current(staff, null)).toContain('Working in <strong>Staff (staff)</strong>');
    expect(current(null, 'offline')).toMatch(/offline.*No organisation selected.*Find an organisation/);
    const customer = { ...staff, id: 'c1', name: 'Acme', kind: 'customer', billingRef: 'cus_1', seatsUsed: 3, maxSeats: 5 };
    const summary = renderToStaticMarkup(createElement(OrgSummary, { org: customer, pages: [{ tab: 'admin-users', label: 'Users' }], open: () => {} }));
    for (const text of ['Acme', 'c1', 'Customer', 'Active', '3 of 5 used', 'cus_1', '>Users</button>']) expect(summary).toContain(text);
  });

  it('refuses a malformed list', () => {
    expect(parseStaffOrgs({ orgs: [{ ...staff }] })).toEqual([staff]);
    for (const bad of [null, {}, { orgs: [{ id: 1 }] }]) expect(() => parseStaffOrgs(bad)).toThrow();
  });
});
