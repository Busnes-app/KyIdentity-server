import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { resyncQuestion, SystemRowActions } from './AdminSystems';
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
  it('say before a resync that a suite app deletes people again', () => {
    const webhook: PairedSystem = { ...system, systemType: 'suite_webhook' };
    const deletes = 'People deleted here are deleted in the app again, with their files in KyDrive and their personal calendars.';
    expect(resyncQuestion(webhook)).toBe(`Resync 'KyDrive'? The app gets every account again. ${deletes}`);
    expect(row(webhook)).toContain(`title="${deletes}"`);
    for (const systemType of ['scim', 'active_directory'] as const) {
      expect(resyncQuestion({ ...system, systemType })).toBeNull();
      expect(row({ ...system, systemType })).not.toContain('deleted in the app');
    }
  });
  it('offer Review connection for a legacy type and hold its resync', () => {
    const html = row({ ...system, systemType: 'custom' });
    expect(actions(html)[0]).toBe('Review connection');
    expect(html).toMatch(/<button type="button" class="row-action" disabled=""[^>]*>[\s\S]*?Resync directory/);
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
