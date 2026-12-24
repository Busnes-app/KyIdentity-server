import React, { useState } from 'react';
import { apiRequest, errorMessage } from '../api';
import { names } from '../brand';
import { DEVICES_ERASE } from '../erasing';
import { describeInstant } from '../instant';
import type { DeletedUser } from '../types';
import { Modal } from './Modal';
import { isCancelled, useStepUp } from './StepUpPrompt';

/** What the confirmation says before a deletion; days is the server's wait. */
export function deletionQuestion(username: string, pending: boolean, appsErase: boolean, now = new Date()): string {
  if (pending) return `Delete '${username}'? This account was never activated. It is erased at once, and this can't be undone.`;
  const date = new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000).toLocaleDateString(undefined, { dateStyle: 'long' });
  return `Delete account '${username}'? Access ends now. You can undo this for 30 days: until then the apps keep this person's data, and you can restore the account. ${lost} ${DEVICES_ERASE}\n\n` +
    `On ${date} ${erasure(appsErase)}.\n\n` +
    'Until then the username and email stay taken, and nobody can take over what only this person manages, such as a notebook they alone own. "Erase now" ends the wait.';
}

/** What the apps end for good with the access, also for somebody who comes back. */
const lost = `Links to files in ${names.drive} that this person gave out stop working now for good.`;

/** What an erasure does in each app; on a self-hosted server they know only a deletion (docs/PROVISIONING.md). */
const erasure = (appsErase: boolean) => appsErase ?
  `the account is erased, and ${names.mail}, ${names.notes}, ${names.drive}, ${names.calendar}, ${names.chat} and ${names.vault} erase this person's data` :
  `the account is erased. ${names.drive} deletes this person's files and ${names.calendar} their personal calendars. ${names.mail}, ${names.notes} and ${names.chat} keep their data, but the account there stays closed`;

/** The accounts that wait for their erasure: give one back, or erase it before the date. */
export const DeletedUsers: React.FC<{ users: readonly DeletedUser[]; appsErase: boolean; onChanged: () => void }> = ({ users, appsErase, onChanged }) => {
  const [busy, setBusy] = useState(false);
  const [erasing, setErasing] = useState<DeletedUser | null>(null);
  const [typed, setTyped] = useState('');
  const [error, setError] = useState<string | null>(null);
  const { requestGrant, stepUpPrompt } = useStepUp();

  const restore = async (u: DeletedUser) => {
    const path = `/api/admin/users/${u.id}/restore`;
    setBusy(true);
    try {
      const grant = await requestGrant(`Restoring '${u.username}' gives this person their access back.`, `POST ${path}`);
      await apiRequest(path, { method: 'POST', stepUpToken: grant });
      onChanged();
      alert(`${u.username} is restored. They have to sign in again everywhere, connect computers and apps again, and give out links to files in ${names.drive} again. Data that was only on their phone is gone.`);
    } catch (err) {
      if (!isCancelled(err)) alert(errorMessage(err, 'Failed to restore the account'));
    } finally {
      setBusy(false);
    }
  };

  const erase = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!erasing) return;
    const path = `/api/admin/users/${erasing.id}/erase`;
    setBusy(true);
    setError(null);
    try {
      const grant = await requestGrant(`Erasing '${erasing.username}' can't be undone.`, `POST ${path}`);
      await apiRequest(path, { method: 'POST', body: JSON.stringify({ confirm: typed }), stepUpToken: grant });
      setErasing(null);
      onChanged();
    } catch (err) {
      if (!isCancelled(err)) setError(errorMessage(err, 'Failed to erase the account'));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {stepUpPrompt}
      <div className="table-card">
        <table className="admin-table users-table">
          <thead>
            <tr>
              <th>Account</th>
              <th>Email</th>
              <th>Role</th>
              <th>Erased on</th>
              <th className="text-right"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {users.length === 0 && <tr><td colSpan={5} className="list-no-match">No deleted accounts match.</td></tr>}
            {users.map((u) => (
              <tr key={u.id}>
                <td data-label="Account">
                  <span className="cell-title">{u.displayName || u.username}</span>
                  {u.displayName && u.displayName !== u.username && <span className="cell-meta font-mono">{u.username}</span>}
                </td>
                <td data-label="Email" className="text-muted">{u.email}</td>
                <td data-label="Role">{u.role === 'admin' ? 'Administrator' : 'User'}</td>
                <td data-label="Erased on">{describeInstant(u.eraseAfter)}</td>
                <td data-label="Actions" className="text-right">
                  <button type="button" className="secondary-btn sm" disabled={busy} aria-label={`Restore ${u.username}`} onClick={() => restore(u)}>Restore</button>{' '}
                  <button type="button" className="secondary-btn sm" disabled={busy} aria-label={`Erase ${u.username} now`} onClick={() => { setTyped(''); setError(null); setErasing(u); }}>Erase now</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {erasing && (
        <Modal title={`Erase ${erasing.username} now`} onClose={() => setErasing(null)}>
          <form onSubmit={erase}>
            <div className="modal-body">
              {error && <div className="alert-box error" role="alert">{error}</div>}
              <p>Now {erasure(appsErase)}. This can't be undone.</p>
              <div className="form-group">
                <label className="form-label" htmlFor="erase-confirm">Type the username {erasing.username} to confirm</label>
                <input id="erase-confirm" className="form-input" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />
              </div>
            </div>
            <div className="modal-footer">
              <button type="button" className="secondary-btn" onClick={() => setErasing(null)}>Cancel</button>
              <button type="submit" className="primary-btn" disabled={busy || typed.trim().toLowerCase() !== erasing.username.toLowerCase()}>Erase now</button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
};
