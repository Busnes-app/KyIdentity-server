import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SystemRowActions } from './AdminSystems';
import { resyncApp, resyncQuestion, retryDelivery } from '../resend';
import { RefusedRemovalsTable } from './RefusedRemovals';
import { FailingDeliveriesTable } from './SyncDeliveries';
import { UrlCell } from './UrlCell';
import type { PairedSystem } from '../types';

const system: PairedSystem = {
  id: 's1', name: 'KyDrive', systemType: 'scim', callbackUrl: 'https://drive.urlxl.com/scim/v2', status: 'active',
  createdAt: '', groupsEnabled: false, reconcileHours: 0, provisioningHold: false,
};
const none = () => {};
const actions = (html: string) => [...html.matchAll(/class="row-action[^"]*"[^>]*>(?:<svg[\s\S]*?<\/svg>)?([^<]+)/g)].map((m) => m[1]);
const row = (s: PairedSystem) => renderToStaticMarkup(<SystemRowActions system={s} onConnection={none} onDeliveries={none} onProvisioning={none} onTest={none} onResync={none} onDelete={none} />);

describe('suite sync row actions', () => {
  it('sit behind one ⋯ button, with no row of outlined buttons', () => {
    const html = row(system);
    expect(html).toMatch(/<button type="button" class="icon-btn sm" popover[Tt]arget="[^"]+" aria-label="More actions for KyDrive"><svg[^>]*aria-hidden="true"/);
    expect(html).not.toContain('secondary-btn');
  });
  it('give every type the same menu shape, SCIM adding its connection items, Disconnect last', () => {
    expect(actions(row(system))).toEqual(['Connection settings', 'Deliveries', 'Provisioning', 'Test connection', 'Resync directory', 'Disconnect']);
    expect(actions(row({ ...system, systemType: 'suite_webhook' }))).toEqual(['Deliveries', 'Provisioning', 'Resync directory', 'Disconnect']);
  });
  it('say before a resync that a suite app deletes people, for good', () => {
    const webhook: PairedSystem = { ...system, systemType: 'suite_webhook' };
    const deletes = 'People deleted here are deleted in the app too, with their files in KyDrive and their personal calendars, and that can’t be undone.';
    expect(resyncQuestion(webhook)).toBe(`Resync 'KyDrive'? The app gets every account again. ${deletes}`);
    expect(row(webhook)).toContain(`title="${deletes}"`);
    for (const systemType of ['scim', 'active_directory'] as const) {
      expect(resyncQuestion({ ...system, systemType })).toBe("Resync 'KyDrive'? The app gets every account again.");
      expect(row({ ...system, systemType })).not.toContain('deleted in the app');
    }
  });
  it('offer Review connection for a legacy type and hold its resync', () => {
    const html = row({ ...system, systemType: 'custom' });
    expect(actions(html)[0]).toBe('Review connection');
    expect(html).toMatch(/<button type="button" class="row-action" disabled=""[^>]*>[\s\S]*?Resync directory/);
  });
});

describe('hosted repairs', () => {
  it('leave out what the deployment sets: the connection itself', () => {
    const repairs = (s: PairedSystem) => actions(renderToStaticMarkup(<SystemRowActions system={s} onDeliveries={none} onProvisioning={none} onTest={none} onResync={none} />));
    expect(repairs(system)).toEqual(['Deliveries', 'Provisioning', 'Test connection', 'Resync directory']);
    expect(repairs({ ...system, systemType: 'custom' })).toEqual(['Deliveries', 'Provisioning', 'Resync directory']);
  });
});

describe('url cell', () => {
  it('truncates one line and keeps every URL in the title', () => {
    const html = renderToStaticMarkup(<UrlCell values={['https://yard.urlxl.us:30443/api/sso/kyidentity/callback', 'https://yard.urlxl.com/cb']} />);
    expect(html).toBe('<span class="cell-stack"><span class="cell-truncate font-mono" title="https://yard.urlxl.us:30443/api/sso/kyidentity/callback\nhttps://yard.urlxl.com/cb">https://yard.urlxl.us:30443/api/sso/kyidentity/callback</span><span class="cell-meta">+1 more</span></span>');
  });
});

describe('refused removals table', () => {
  it('explains that automatic retries stopped and offers an operator Retry action', () => {
    const html = renderToStaticMarkup(<RefusedRemovalsTable
      tasks={[{
        systemId: 'sys-1', systemName: 'KyPost', userId: 'u-1', username: 'admin', eventType: 'user.updated',
        httpStatus: 422, errorBody: 'refusing to remove the last active admin', attempts: 1,
        firstSeenAt: '2026-12-11T00:00:00Z', lastAttemptAt: '2026-12-11T00:00:00Z',
      }]}
      message=""
      busyKey=""
      onRetry={none}
    />);
    expect(html).toContain('automatic retries have stopped');
    expect(html).toContain('HTTP 422');
    expect(html).toContain('refusing to remove the last active admin');
    expect(html).toMatch(/<button type="button" class="secondary-btn sm">Retry<\/button>/);
  });
});

describe('failing deliveries table', () => {
  it('offers Retry on permanently refused group.updated deliveries', () => {
    const html = renderToStaticMarkup(<FailingDeliveriesTable
      failing={[{
        userId: 'grp-1', eventType: 'group.updated', status: 'failed', attempts: 1,
        lastError: 'receiver answered HTTP 422', nextAttemptAt: undefined, httpStatus: 422, errorBody: 'invalid group payload',
        refusedAt: '2026-12-11T00:00:00Z',
      }]}
      busy={false}
      onRetry={none}
    />);
    expect(html).toContain('grp-1');
    expect(html).toContain('group.updated');
    expect(html).toContain('Stopped (permanent refusal)');
    expect(html).toMatch(/<button type="button" class="secondary-btn sm">Retry<\/button>/);
  });
});

describe('a resync and every retry', () => {
  afterEach(() => vi.unstubAllGlobals());
  const answering = (body: unknown) => {
    const fetch = vi.fn(async (_url: string, _init: RequestInit) => Response.json(body));
    vi.stubGlobal('fetch', fetch);
    return fetch;
  };
  it('ask for the password and second factor, and send nothing without them', async () => {
    const fetch = answering({ csrfToken: 'c', success: true, active: 3, inactive: 2, deleted: 1, erased: 0 });
    const refused = async () => { throw new Error('cancelled'); };
    await expect(resyncApp(system, refused)).rejects.toThrow('cancelled');
    await expect(retryDelivery(system, 'u 1', refused)).rejects.toThrow('cancelled');
    expect(fetch).not.toHaveBeenCalled();

    const requestGrant = vi.fn(async (_reason: string, _operation: string) => 'grant');
    expect(await resyncApp(system, requestGrant)).toEqual({ active: 3, inactive: 2, deleted: 1, erased: 0 });
    await retryDelivery(system, 'u 1', requestGrant);
    expect(requestGrant.mock.calls.map((c) => c[1])).toEqual(['POST /api/admin/systems/s1/resync', 'POST /api/admin/systems/s1/provisioning/u%201/retry']);
    expect(requestGrant.mock.calls[1][0]).toContain('that can’t be undone');
    const sent = fetch.mock.calls.filter(([url]) => /resync|retry/.test(url));
    expect(sent.map(([, init]) => new Headers(init.headers).get('X-KyIdentity-StepUp'))).toEqual(['grant', 'grant']);
  });
});
