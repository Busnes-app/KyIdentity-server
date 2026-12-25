import React, { useEffect, useState } from 'react';
import { apiJson, apiRequest, errorMessage } from '../api';
import { parseOffboarding } from '../parsers';
import { LogoutDeliveries } from './SessionList';
import { RefreshCw } from 'lucide-react';
import type { Offboarding, OffboardingTarget } from '../types';
import { Modal } from './Modal';
import { isCancelled, useStepUp } from './StepUpPrompt';
import { retryDelivery } from '../resend';

const observedLabel: Record<OffboardingTarget['observed'], string> = {
  '': 'Not listed yet', present_active: 'Still active at target', present_inactive: 'Inactive at target', absent: 'Absent at target', unsupported: 'Verification unsupported',
};
const when = (iso?: string) => (iso ? new Date(iso).toLocaleString() : '');

function targetBadge(t: OffboardingTarget): { status: 'success' | 'warning' | 'danger'; text: string } {
  if (!t.recorded) return { status: 'warning', text: 'Still provisioned' };
  if (t.contradicted) return { status: 'danger', text: 'Still active at target' };
  if (t.verified) return { status: 'success', text: 'Verified' };
  if (t.acknowledged) return { status: 'success', text: 'Acknowledged' };
  if (t.lastEvent?.status === 'failed') return { status: 'danger', text: 'Failed' };
  return { status: 'warning', text: t.blocked ? 'Blocked' : 'Pending' };
}

/**
 * Per-app completion of one account's removal. It is honest about three different
 * things: what was queued, what each app acknowledged, and what a later listing actually
 * saw. "Complete" is claimed only when every target is verified.
 */
export const OffboardingView: React.FC<{ userId: string; username: string; onClose: () => void }> = ({ userId, username, onClose }) => {
  const [off, setOff] = useState<Offboarding | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { requestGrant, stepUpPrompt } = useStepUp();

  const load = async () => {
    try {
      setOff(await apiJson(`/api/admin/users/${userId}/offboarding`, parseOffboarding));
      setError(null);
    } catch (err) {
      setError(errorMessage(err, 'Failed to load offboarding status'));
    }
  };
  useEffect(() => { load(); }, [userId]);

  const retry = async (send: () => Promise<unknown>, failure: string) => {
    try {
      await send();
      load();
    } catch (err) {
      if (isCancelled(err)) return;
      alert(errorMessage(err, failure));
    }
  };

  const untold = off?.logoutsGivenUp ?? [];
  const summary = !off ? '' : off.active ? 'The account is active; nothing has been removed.'
    : off.verified ? 'Complete: every target verified the removal.'
    : off.acknowledged ? 'Acknowledged by every target; not yet verified by a listing.'
    : untold.length > 0 && off.targets.every((t) => t.acknowledged) && off.logouts.every((d) => d.status === 'delivered') ? 'An app was never told of a sign-out.'
    : 'Removal still pending on at least one target.';
  const badge = !off ? '' : off.active ? 'Not offboarded' : off.verified ? 'Complete' : off.acknowledged ? 'Acknowledged' : 'Pending';

  return (
    <Modal title={`Offboarding ${username}`} onClose={onClose}>
      {stepUpPrompt}
      <div className="modal-body">
        {error && <div className="form-error" role="alert">{error}</div>}
        {off && (
          <>
            <p>
              <span className="ky-status" data-ky-status={off.active ? 'danger' : off.acknowledged ? 'success' : 'warning'}>{badge}</span>{' '}
              {summary}{off.deleted ? ' The directory account is deleted; remote mappings are kept for retries.' : ''}
            </p>
            <div className="device-list">
              {off.targets.length === 0 ? (
                <div className="empty-box"><p>No paired product holds this account.</p></div>
              ) : (
                off.targets.map((t) => {
                  const b = targetBadge(t);
                  const ev = t.lastEvent;
                  return (
                    <div key={t.systemId} className="device-card">
                      <div className="device-info">
                        <span className="device-name">
                          {t.systemName}
                          <span className="ky-status" data-ky-status={b.status}> {b.text}</span>
                          {t.systemStatus === 'disabled' && <span className="ky-status"> Connector disabled</span>}
                        </span>
                        <span className="device-id-mono">
                          {ev ? `${ev.type} ${ev.status} · ${ev.attempts} attempt${ev.attempts === 1 ? '' : 's'} · ${when(ev.updatedAt)}` : 'nothing sent yet'}
                          {ev?.status === 'pending' && ev.nextAttemptAt ? ` · next ${when(ev.nextAttemptAt)}` : ''}
                          {ev?.error ? ` · ${ev.error}` : ''}
                          {` · ${observedLabel[t.observed]}${t.observedAt ? ` ${when(t.observedAt)}` : ''}`}
                        </span>
                      </div>
                      {t.recorded && !t.acknowledged && !t.blocked && (
                        <button className="icon-btn" onClick={() => retry(() => retryDelivery({ id: t.systemId, name: t.systemName }, userId, requestGrant), 'Failed to retry delivery')} title="Retry now" aria-label={`Retry delivery to ${t.systemName}`}>
                          <RefreshCw size={16} />
                        </button>
                      )}
                    </div>
                  );
                })
              )}
            </div>
            <div className="section-header">
              <div className="section-title-wrap"><h3>Sign-out notifications</h3></div>
            </div>
            {untold.map((g) => (
              <p key={`${g.app}-${g.at}`}>{g.app} was never told of {g.count === 1 ? 'a sign-out' : `${g.count} sign-outs`}. It was tried for 90 days, until {when(g.at)}; no session from before the sign-out lasts longer.</p>
            ))}
            <LogoutDeliveries logouts={off.logouts} onRetryLogout={(d) => retry(() => apiRequest(`/api/admin/users/${userId}/logouts/${d.id}/retry`, { method: 'POST' }), 'Failed to retry sign-out notification')} />
          </>
        )}
      </div>
      <div className="modal-footer">
        <button type="button" className="secondary-btn" onClick={load}>Refresh</button>
        <button type="button" className="primary-btn" onClick={onClose}>Close</button>
      </div>
    </Modal>
  );
};
