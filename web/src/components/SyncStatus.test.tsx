import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parsePairedSystems } from '../parsers';
import { PageRefusal } from './PageRefusal';
import { SyncStatusTable } from './SyncStatus';

// The answer of a hosted server: no callbackUrl, and the two counts.
const answer = { systems: [
  { id: 's1', name: 'Notes', systemType: 'kynotes', status: 'failing', lastSyncedAt: null, createdAt: '2026-12-01T00:00:00Z', groupsEnabled: false, provisioningHold: true, reconcileHours: 0, waiting: 4, refused: 2 },
  { id: 's2', name: 'Other', systemType: 'custom', status: 'active', lastSyncedAt: null, createdAt: '2026-12-01T00:00:00Z', groupsEnabled: false, provisioningHold: false, reconcileHours: 0, waiting: 0, refused: 0 },
] };

describe('hosted suite sync', () => {
  it('shows each app’s state and counts, and nothing to press', () => {
    const html = renderToStaticMarkup(<SyncStatusTable systems={parsePairedSystems(answer)} />);
    for (const text of ['Notes', 'Failing', 'Held after a restore', 'None yet', '>4<', '>2<']) expect(html).toContain(text);
    // An app without a delivery protocol gets nothing, whatever its last status says.
    expect(html).toContain('Delivery paused');
    expect(html).not.toContain('Active');
    expect(html).not.toContain('<button');
    expect(html).not.toContain('://');
    expect(renderToStaticMarkup(<SyncStatusTable systems={[]} />)).toContain('No app is connected yet.');
  });
});

describe('page refusal', () => {
  it('says why a page doesn’t open', () => {
    expect(renderToStaticMarkup(<PageRefusal reason="hidden" />)).toContain('doesn’t have this page');
    expect(renderToStaticMarkup(<PageRefusal reason="denied" />)).toMatch(/role="alert".*doesn’t have the rights/);
  });
});
