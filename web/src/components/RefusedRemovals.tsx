import { useCallback, useEffect, useState } from 'react';
import { apiJson, errorMessage } from '../api';
import { parseRefusedRemovals } from '../parsers';
import { isCancelled, useStepUp } from './StepUpPrompt';
import { retryDelivery } from '../resend';

export type RefusedRemovalTask = ReturnType<typeof parseRefusedRemovals>[number];

export function RefusedRemovalsTable({ tasks, message, busyKey, onRetry }: {
  tasks: RefusedRemovalTask[];
  message: string;
  busyKey: string;
  onRetry: (task: RefusedRemovalTask) => void;
}) {
  return <section className="table-card" aria-label="Refused removals" style={{ padding: '1rem', marginBottom: '1rem' }}>
    <h3>Refused removals</h3>
    <p>These apps permanently refused to remove or disable an account, so automatic retries have stopped and the account may still work there. Resolve the cause in the app (for example, give it another administrator), then retry.</p>
    {message && <p role="status">{message}</p>}
    <table className="admin-table"><thead><tr><th>App</th><th>User</th><th>Receiver answer</th><th>First refused</th><th>Attempts</th><th>Actions</th></tr></thead>
      <tbody>{tasks.map(t => {
        const key = `${t.systemId}/${t.userId}/${t.eventType}`;
        return <tr key={key}><td>{t.systemName}</td><td>{t.username || <span className="cell-id">{t.userId}</span>}</td>
          <td>HTTP {t.httpStatus}{t.errorBody && <><br /><span className="cell-id">{t.errorBody}</span></>}</td>
          <td>{new Date(t.firstSeenAt).toLocaleString()}</td><td>{t.attempts}</td>
          <td><button type="button" className="secondary-btn sm" disabled={busyKey !== ''} onClick={() => onRetry(t)}>Retry</button></td></tr>;
      })}</tbody></table>
  </section>;
}

/** Removals a receiver definitively refused: automatic retries stopped, so the account may still be live there. */
export function RefusedRemovals() {
  const [tasks, setTasks] = useState<RefusedRemovalTask[]>([]);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [busyKey, setBusyKey] = useState('');
  const { requestGrant, stepUpPrompt } = useStepUp();
  const load = useCallback(() => {
    apiJson('/api/admin/directory-tasks', parseRefusedRemovals).then(
      rows => { setError(''); setTasks(rows); },
      err => setError(errorMessage(err, 'Could not load refused removals')),
    );
  }, []);
  useEffect(() => { load(); }, [load]);
  async function retry(t: RefusedRemovalTask) {
    setBusyKey(`${t.systemId}/${t.userId}`);
    setMessage('');
    try {
      await retryDelivery({ id: t.systemId, name: t.systemName }, t.userId, requestGrant);
      setMessage('Removal re-queued for delivery.');
      load();
    } catch (err) {
      if (!isCancelled(err)) setMessage(errorMessage(err, 'Could not retry removal'));
    } finally {
      setBusyKey('');
    }
  }
  if (error) return <div className="alert-box error" role="alert">{error}</div>;
  if (tasks.length === 0) return null;
  return <>{stepUpPrompt}<RefusedRemovalsTable tasks={tasks} message={message} busyKey={busyKey} onRetry={(t) => void retry(t)} /></>;
}
