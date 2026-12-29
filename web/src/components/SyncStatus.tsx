import { useCallback, useEffect, useState } from 'react';
import { apiJson, errorMessage } from '../api';
import { parsePairedSystems } from '../parsers';
import { PairedSystem } from '../types';
import { needsReview } from './AdminSystems';

const STATUS = {
  active: ['success', 'Active'],
  failing: ['danger', 'Failing'],
  disabled: [undefined, 'Disabled'],
} as const;

/** Suite sync on a hosted server: what each app still has to be told. Repairs are under Operations. */
export function SyncStatus() {
  const [systems, setSystems] = useState<PairedSystem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    setError(null);
    try {
      setSystems(await apiJson('/api/admin/systems', parsePairedSystems));
    } catch (err) {
      setError(errorMessage(err, 'Could not load the apps'));
    }
  }, []);
  useEffect(() => { void load(); }, [load]);

  return (
    <div className="admin-page">
      <div className="page-header"><div>
        <h1 className="page-title">Suite sync</h1>
        <p>Account changes this server sends to each app. Repairs are under Operations.</p>
      </div></div>
      {error && <div className="alert-box error" role="alert">{error} <button className="secondary-btn sm" onClick={() => void load()}>Retry</button></div>}
      {systems && <SyncStatusTable systems={systems} />}
    </div>
  );
}

export function SyncStatusTable({ systems }: { systems: PairedSystem[] }) {
  if (systems.length === 0) return <p className="empty-box">No app is connected yet.</p>;
  return (
    <div className="table-card"><table className="admin-table systems-table">
      <thead><tr><th>App</th><th>Status</th><th>Last delivery</th><th>Waiting</th><th>Refused</th></tr></thead>
      <tbody>{systems.map(s => {
        const [tone, text] = needsReview(s) ? ['warning', 'Delivery paused'] : STATUS[s.status];
        return (
          <tr key={s.id}>
            <td data-label="App"><span className="cell-title">{s.name}</span></td>
            <td data-label="Status" className="cell-badges">
              <span className="ky-status" data-ky-status={tone}>{text}</span>
              {s.provisioningHold && <span className="ky-status" data-ky-status="warning">Held after a restore</span>}
            </td>
            <td data-label="Last delivery" className="tabular">{s.lastSyncedAt ? new Date(s.lastSyncedAt).toLocaleString() : 'None yet'}</td>
            <td data-label="Waiting" className="tabular">{s.waiting ?? 'Unknown'}</td>
            <td data-label="Refused" className="tabular">{s.refused ?? 'Unknown'}</td>
          </tr>
        );
      })}</tbody>
    </table></div>
  );
}
