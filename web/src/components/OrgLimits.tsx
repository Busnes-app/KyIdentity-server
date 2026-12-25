import { useEffect, useState } from 'react';
import { ApiError, apiJson, apiRequest, errorMessage, isRecord } from '../api';
import { blockPrompt, OrgBlockBox, type BlockRequest, type StaffBlock } from './OrgBlock';
import { isCancelled, useStepUp } from './StepUpPrompt';

export interface OrgLimitsData {
  name: string;
  max_seats: number;
  seats_used: number;
  storage_bytes: number;
  storage_per_seat_bytes: number;
  pool_bytes: number;
  used_bytes: number;
  revision: number;
  org_revision: number;
  plan: string;
  status: string;
  status_reason: string;
  /** Unix seconds, or 0. */
  delete_after: number;
  /** The restore that still holds the organisation, or empty. */
  restore_hold: string;
  /** Sent for a held organisation, if the activity log knows one. */
  last_sign_in: string;
  /** Staff may open it although the backup had it closed, or nothing but the restore closes it. */
  can_open: boolean;
  block: StaffBlock | null;
  storage_usage: Record<string, { used_bytes: number; reported_at: number }>;
}
export function parseOrgLimits(v: unknown): OrgLimitsData {
  if (!isRecord(v)) throw new Error('Organisation limits are malformed');
  const keys = ['max_seats', 'seats_used', 'storage_bytes', 'storage_per_seat_bytes', 'pool_bytes', 'used_bytes', 'revision', 'org_revision'];
  for (const k of keys) if (typeof v[k] !== 'number' || !Number.isSafeInteger(v[k]) || v[k] < 0) throw new Error('Organisation limits are malformed');
  if (v.restore_hold !== undefined && typeof v.restore_hold !== 'string' || v.last_sign_in !== undefined && typeof v.last_sign_in !== 'string' ||
    v.can_open !== undefined && typeof v.can_open !== 'boolean' || v.delete_after !== undefined && v.delete_after !== null && !Number.isSafeInteger(v.delete_after)) throw new Error('Restore hold is malformed');
  if (typeof v.name !== 'string' || typeof v.plan !== 'string' || typeof v.status !== 'string' || typeof v.status_reason !== 'string' || !isRecord(v.storage_usage)) throw new Error('Organisation limits are malformed');
  let block: StaffBlock | null = null;
  if (v.block !== undefined && v.block !== null) {
    const b = v.block;
    if (!isRecord(b) || typeof b.category !== 'string' || typeof b.note !== 'string' || typeof b.at !== 'number' || !Number.isSafeInteger(b.at)) throw new Error('Block is malformed');
    block = { category: b.category, note: b.note, at: b.at };
  }
  const usage: OrgLimitsData['storage_usage'] = {};
  for (const [app, u] of Object.entries(v.storage_usage)) {
    if (!isRecord(u) || typeof u.used_bytes !== 'number' || !Number.isSafeInteger(u.used_bytes) || u.used_bytes < 0 || typeof u.reported_at !== 'number' || !Number.isSafeInteger(u.reported_at)) throw new Error('Storage report is malformed');
    usage[app] = { used_bytes: u.used_bytes, reported_at: u.reported_at };
  }
  // Each field was checked at the JSON boundary above.
  return { name: v.name, block, max_seats: Number(v.max_seats), seats_used: Number(v.seats_used), storage_bytes: Number(v.storage_bytes), storage_per_seat_bytes: Number(v.storage_per_seat_bytes), pool_bytes: Number(v.pool_bytes), used_bytes: Number(v.used_bytes), revision: Number(v.revision), org_revision: Number(v.org_revision), plan: v.plan, status: v.status, status_reason: v.status_reason, delete_after: Number(v.delete_after ?? 0), restore_hold: typeof v.restore_hold === 'string' ? v.restore_hold : '', last_sign_in: typeof v.last_sign_in === 'string' ? v.last_sign_in : '', can_open: v.can_open === true, storage_usage: usage };
}

/** What staff decide about a held organisation (POST /api/admin/org/restore-hold). */
export interface RestoreDecision {
  status: 'active' | 'suspended' | 'deletion_scheduled';
  status_reason: string;
}

const closedReasons = { payment: 'open payment', abuse: 'abuse', operator: 'our own decision' };
type ClosedReason = keyof typeof closedReasons;
const isClosedReason = (v: string): v is ClosedReason => v in closedReasons;

/** How the backup had the organisation, before the restore held it. */
export function backupState(status: string, reason: string): string {
  if (status === 'deletion_scheduled') return 'scheduled for deletion';
  return isClosedReason(reason) ? `suspended: ${closedReasons[reason]}` : 'active';
}

/**
 * The end of a restore hold, decided by staff. The server says what can be opened: not what was
 * closed for abuse, by us, or by its account holder's own deletion.
 */
export function RestoreHoldBox({ data, busy, onDecide }: {
  data: Pick<OrgLimitsData, 'restore_hold' | 'plan' | 'status' | 'status_reason' | 'delete_after' | 'last_sign_in' | 'can_open'>;
  busy: boolean;
  onDecide: (decision: RestoreDecision) => void;
}) {
  const [reason, setReason] = useState<ClosedReason | ''>(isClosedReason(data.status_reason) ? data.status_reason : '');
  if (!data.restore_hold) return null;
  const scheduled = data.status === 'deletion_scheduled';
  const wasOpen = data.status_reason === 'restore_reconciliation' && !scheduled;
  return <section className="alert-box" aria-label="Restore hold"><div>
    <p role="status"><strong>A restore holds this organisation.</strong> Compare it with billing’s own report before you decide: this page shows only what the backup says, and billing isn’t asked.</p>
    <ul>
      <li>Plan: {data.plan || 'none'}</li>
      <li>In the backup: {backupState(data.status, data.status_reason)}{scheduled && data.delete_after > 0 && ` on ${new Date(data.delete_after * 1000).toLocaleDateString()}`}</li>
      <li>Last sign-in: {data.last_sign_in ? new Date(data.last_sign_in).toLocaleString() : 'none in the activity log'}</li>
    </ul>
    {data.can_open && <>
      {!wasOpen && <p>In the backup this organisation was {scheduled ? 'due for deletion' : 'unpaid'}. Open it only if billing shows it as paid now.{scheduled && ' That takes the deletion back.'}</p>}
      <p><button type="button" className="secondary-btn" disabled={busy} onClick={() => onDecide({ status: 'active', status_reason: '' })}>Open</button></p>
    </>}
    {scheduled ? <>
      <p>{data.can_open ? 'Otherwise the' : 'The'} deletion goes on, on a day at least 7 days from now.</p>
      <button type="button" className="secondary-btn" disabled={busy} onClick={() => onDecide({ status: 'deletion_scheduled', status_reason: '' })}>End the hold, keep the deletion</button>
    </> : <>
      {!data.can_open && <p>It was closed for this reason before the restore, so it stays closed here. After that you can lift the block on this page.</p>}
      <div className="form-group">
        <label className="form-label" htmlFor="restore-reason">Keep closed because of</label>
        <select className="form-input" id="restore-reason" value={reason} disabled={busy} onChange={e => setReason(isClosedReason(e.target.value) ? e.target.value : '')}>
          <option value="">Choose a reason</option>
          {Object.entries(closedReasons).filter(([key]) => key !== 'payment' || data.status_reason !== 'abuse' && data.status_reason !== 'operator').map(([key, text]) => <option key={key} value={key}>{text}</option>)}
        </select>
      </div>
      <button type="button" className="secondary-btn" disabled={busy || !reason} onClick={() => onDecide({ status: 'suspended', status_reason: reason })}>Keep closed</button>
    </>}
  </div></section>;
}

const decisionPrompt = (d: RestoreDecision) =>
  (d.status === 'active' ? 'Open this organisation?' : d.status === 'suspended' ? 'End the restore’s hold and keep this organisation closed?' : 'End the restore’s hold and let the scheduled deletion go on?') +
  ' Dates that passed since the backup count again from now, at least 7 days ahead.';

export function OrgLimits({ onSettled }: { onSettled: (status: string) => void }) {
  const [data, setData] = useState<OrgLimitsData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [needsAck, setNeedsAck] = useState(false);
  const [ack, setAck] = useState(false);
  const { requestGrant, stepUpPrompt } = useStepUp();
  const load = async () => { try { setData(await apiJson('/api/admin/org/limits', parseOrgLimits)); setError(null); } catch (e) { setError(errorMessage(e)); } };
  useEffect(() => { void load(); }, []);
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); if (!data) return; setBusy(true); setError(null);
    try {
      const path = '/api/admin/org/limits';
      const stepUpToken = await requestGrant('Change this organisation’s seats and storage pool.', `PUT ${path}`);
      await apiRequest(path, { method: 'PUT', stepUpToken, body: JSON.stringify({ max_seats: data.max_seats, storage_bytes: data.storage_bytes, storage_per_seat_bytes: data.storage_per_seat_bytes, storage_over_pool_ack: needsAck && ack }) });
      setNeedsAck(false); setAck(false); await load();
    } catch (e) {
      if (!isCancelled(e)) {
        if (e instanceof ApiError && e.code === 'storage_over_pool') setNeedsAck(true);
        setError(errorMessage(e, 'Could not save limits'));
      }
    } finally { setBusy(false); }
  };
  const act = async (path: string, prompt: string, body: object, status: string) => {
    if (!data) return; setBusy(true); setError(null);
    try {
      const stepUpToken = await requestGrant(prompt, `POST ${path}`);
      await apiRequest(path, { method: 'POST', stepUpToken, body: JSON.stringify({ org_revision: data.org_revision, ...body }) });
      onSettled(status); await load();
    } catch (e) { if (!isCancelled(e)) setError(errorMessage(e)); } finally { setBusy(false); }
  };
  const decide = (decision: RestoreDecision) =>
    act('/api/admin/org/restore-hold', decisionPrompt(decision), { restore_generation: data?.restore_hold, ...decision }, decision.status);
  const setBlock = (request: BlockRequest) => {
    if (!data) return;
    const lift = 'status' in request;
    void act(lift ? '/api/admin/org/block/lift' : '/api/admin/org/block', blockPrompt(data.name, request), request,
      lift ? request.status : data.status === 'deletion_scheduled' ? data.status : 'suspended');
  };
  return <div className="settings-section"><div className="modal-body">
    <h2>Seats and storage</h2>
    {error && <div className="alert-box error" role="alert">{error}<button type="button" className="secondary-btn" disabled={busy} onClick={() => void load()}>Reload</button></div>}
    {!data && !error && <p role="status">Loading limits…</p>}
    {data && <>
      <p>{data.seats_used} seats in use. Reported storage: {data.used_bytes.toLocaleString()} bytes of {data.pool_bytes.toLocaleString()} bytes.</p>
      {Object.entries(data.storage_usage).length === 0 ? <p>No app has reported storage yet.</p> : <ul>{Object.entries(data.storage_usage).map(([app, u]) => <li key={app}>{app}: {u.used_bytes.toLocaleString()} bytes · reported {new Date(u.reported_at * 1000).toLocaleString()}</li>)}</ul>}
      <form onSubmit={e => void save(e)}>
        {(['max_seats', 'storage_bytes', 'storage_per_seat_bytes'] as const).map(key => <div className="form-group" key={key}>
          <label className="form-label" htmlFor={`org-${key}`}>{key === 'max_seats' ? 'Maximum seats' : key === 'storage_bytes' ? 'Base storage (bytes)' : 'Storage per seat (bytes)'}</label>
          <input className="form-input" id={`org-${key}`} type="number" required min={key === 'max_seats' ? 1 : 0} max={key === 'max_seats' ? 1000 : key === 'storage_bytes' ? 2 ** 50 : 2 ** 44} step="1" disabled={busy} value={Number.isNaN(data[key]) ? '' : data[key]} onChange={e => { setData({ ...data, [key]: e.target.valueAsNumber }); setAck(false); }} />
        </div>)}
        {needsAck && <div className="alert-box" role="alert"><label><input type="checkbox" checked={ack} disabled={busy} onChange={e => setAck(e.target.checked)} /> The account holder acknowledges that usage exceeds the new pool. After 7 days, apps refuse additions; reads, exports and deletion remain available.</label></div>}
        <button className="primary-btn" disabled={busy || needsAck && !ack}>Save seats and storage</button>
      </form>
      <RestoreHoldBox data={data} busy={busy} onDecide={d => void decide(d)} />
      <OrgBlockBox key={data.org_revision} data={data} busy={busy} onRequest={setBlock} />
    </>}
    {stepUpPrompt}
  </div></div>;
}
