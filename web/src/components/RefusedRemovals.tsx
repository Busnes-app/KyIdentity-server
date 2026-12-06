import { useEffect, useState } from 'react';
import { apiJson, errorMessage } from '../api';
import { parseRefusedRemovals } from '../parsers';

/** Removals a receiver definitively refused: the account may still be live there. */
export function RefusedRemovals() {
  const [tasks, setTasks] = useState<ReturnType<typeof parseRefusedRemovals>>([]);
  const [error, setError] = useState('');
  useEffect(() => {
    apiJson('/api/admin/directory-tasks', parseRefusedRemovals).then(setTasks, err => setError(errorMessage(err, 'Could not load refused removals')));
  }, []);
  if (error) return <div className="alert-box error" role="alert">{error}</div>;
  if (tasks.length === 0) return null;
  return <section className="table-card" aria-label="Refused removals" style={{ padding: '1rem', marginBottom: '1rem' }}>
    <h3>Refused removals</h3>
    <p>These apps refused to remove or disable an account, so it may still work there. Retrying will not fix it: resolve the cause in the app (for example, give it another administrator), and the next retry clears the task.</p>
    <table className="admin-table"><thead><tr><th>App</th><th>User</th><th>Receiver answer</th><th>First refused</th><th>Attempts</th></tr></thead>
      <tbody>{tasks.map(t => <tr key={`${t.systemId}/${t.userId}`}><td>{t.systemName}</td><td>{t.username || <span className="cell-id">{t.userId}</span>}</td>
        <td>HTTP {t.httpStatus}{t.errorBody && <><br /><span className="cell-id">{t.errorBody}</span></>}</td>
        <td>{new Date(t.firstSeenAt).toLocaleString()}</td><td>{t.attempts}</td></tr>)}</tbody></table>
  </section>;
}
