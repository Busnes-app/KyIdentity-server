import type { PairedSystem } from './types';
import { apiJson } from './api';
import { parseResyncCounts, parseSuccess } from './parsers';
import { names, profile } from './brand';

type RequestGrant = (reason: string, operation: string) => Promise<string>;

// Only a signed webhook hears of a deletion; the other types only ever disable.
export const deletesPeople = (s: Pick<PairedSystem, 'systemType'>) => s.systemType !== 'scim' && s.systemType !== 'active_directory';

// Self-hosted apps delete what belongs to the person; hosted ones keep it until it is erased.
export const resyncDeletes = `People deleted here are deleted in the app too${profile === 'ky' ? `, with their files in ${names.drive} and their personal calendars` : ''}, and that can’t be undone.`;

export const resyncQuestion = (s: PairedSystem) =>
  `Resync '${s.name}'? The app gets every account again.${deletesPeople(s) ? ` ${resyncDeletes}` : ''}`;

/** Every Retry button asks this: the account may be gone here, and the app then deletes it too. */
export const retryQuestion = (app: string) =>
  `Send this account to '${app}' again? If the person is deleted here, a suite app deletes them too, and that can’t be undone.`;

/** Queues every account for the app and returns how many it names as what. A recovery run names itself by its nonce. */
export async function resyncApp(system: PairedSystem, requestGrant: RequestGrant, nonce?: string) {
  const path = `/api/admin/systems/${encodeURIComponent(system.id)}/resync`;
  const stepUpToken = await requestGrant(resyncQuestion(system), `POST ${path}`);
  return apiJson(path, parseResyncCounts, { method: 'POST', stepUpToken, ...(nonce && { body: JSON.stringify({ nonce }) }) });
}

export async function retryDelivery(app: { id: string; name: string }, userId: string, requestGrant: RequestGrant) {
  const path = `/api/admin/systems/${encodeURIComponent(app.id)}/provisioning/${encodeURIComponent(userId)}/retry`;
  const stepUpToken = await requestGrant(retryQuestion(app.name), `POST ${path}`);
  await apiJson(path, parseSuccess, { method: 'POST', stepUpToken });
}
