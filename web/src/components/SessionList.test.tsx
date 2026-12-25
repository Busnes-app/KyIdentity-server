import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import type { LogoutDelivery } from '../types';
import { LogoutDeliveries } from './SessionList';

const queued: LogoutDelivery = { id: 'd1', clientId: 'app', clientName: 'App', status: 'queued', waiting: false, attempts: 0, lastError: '', nextAttemptAt: '2027-03-23T10:00:00Z', updatedAt: '2026-12-23T10:00:00Z' };
const render = (d: LogoutDelivery) => renderToStaticMarkup(<LogoutDeliveries logouts={[d]} onRetryLogout={() => {}} />);

it('shows a logout that waits for its app without a due time or a retry', () => {
  const due = render(queued), waiting = render({ ...queued, waiting: true });
  expect(due).toContain('Pending');
  expect(due).toContain(' · next ');
  expect(due).toContain('Retry now');
  expect(waiting).toContain('Waiting until the app is on again');
  expect(waiting).not.toContain('Pending');
  expect(waiting).not.toContain(' · next ');
  expect(waiting).not.toContain('Retry now');
});

it('says that an app was not told yet, however often it was tried', () => {
  for (const status of ['queued', 'failed'] as const) {
    const refused = render({ ...queued, status, attempts: 7, lastError: 'receiver answered 503' });
    expect(refused).toContain('Not told yet');
    expect(refused).toContain('7 attempts since ');
    expect(refused).toContain('Retry now');
  }
  expect(render({ ...queued, status: 'delivered', attempts: 7 })).toContain('Acknowledged');
});
