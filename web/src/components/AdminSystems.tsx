import { SyncDeliveries } from './SyncDeliveries';
import { RefusedRemovals } from './RefusedRemovals';
import { ProvisioningState } from './ProvisioningState';
import { RecoveryExport } from './RecoveryExport';
import React, { useEffect, useId, useState } from 'react';
import { UrlCell } from './UrlCell';
import type { ADSettingsInput, PairedSystem } from '../types';
import { apiJson, apiRequest, errorMessage } from '../api';
import { isCancelled, useStepUp } from './StepUpPrompt';
import { Modal } from './Modal';
import { ActiveDirectoryPanel, ADFields, blankAD, createActiveDirectory } from './ActiveDirectory';
import { parseAppRecordPage, parseCreatedSystem, parsePairedSystems } from '../parsers';
import {
  RefreshCw,
  Plus,
  Trash2,
  CheckCircle,
  AlertTriangle,
  Copy,
  Check,
  Send,
  Key,
  Globe,
  MoreHorizontal,
  Settings,
  History,
  Users,
  PlugZap,
  FileKey,
} from 'lucide-react';
import { names } from '../brand';
import { deletesPeople, resyncApp, resyncDeletes } from '../resend';

const PRESET_METADATA: Record<
  string,
  { defaultName: string; defaultUrl: string; defaultDesc?: string; defaultIcon?: string }
> = {
  kypost: {
    defaultName: `${names.mail}`,
    defaultUrl: 'https://mail.example.com/scim/v2',
  },
  kypasswords: {
    defaultName: 'KyPasswords Vault',
    defaultUrl: 'https://passwords.example.com/scim/v2',
  },
  kybookmarks: {
    defaultName: 'KyBookmarks',
    defaultUrl: 'https://bookmarks.example.com/api/sync/events',
  },
  kynotes: {
    defaultName: names.notes,
    defaultUrl: 'https://notes.example.com/scim/v2',
  },
  scim: {
    defaultName: 'Nextcloud',
    defaultUrl: 'https://cloud.example.com/apps/user_scim/v2',
    defaultDesc: 'Self-hosted cloud storage & collaboration',
    defaultIcon: 'https://nextcloud.com/media/nextcloud-logo-white.svg',
  },
  active_directory: {
    defaultName: 'Active Directory',
    defaultUrl: '',
  },
  suite_webhook: {
    defaultName: 'Custom signed webhook',
    defaultUrl: 'https://api.example.com/scim/v2',
    defaultDesc: '',
    defaultIcon: '',
  },
};

/** A legacy or unknown type: delivery pauses until an administrator picks a protocol. */
export const needsReview = (s: PairedSystem) => !['scim', 'active_directory', 'suite_webhook', 'kypost', 'kypasswords', 'kybookmarks', 'kynotes'].includes(s.systemType);

/** The connections a restored KyPost can ask for signed evidence: its own type, or the webhook linked to its app. */
export const signsRecovery = (s: PairedSystem, mailSystemId: string) => s.systemType === 'kypost' || s.systemType === 'suite_webhook' && s.id === mailSystemId;

/** Why the server would refuse to sign for this connection whatever is asked; '' when it wouldn't. */
export const recoveryRefusal = (s: PairedSystem) => s.provisioningHold ? 'held after a restore' : s.status === 'disabled' ? 'connection disabled' : '';

/** `operations` is the hosted server's repair page: its rollout makes the connections, so they can't be
 * added, changed or removed there, and their addresses aren't shown. */
export const AdminSystems: React.FC<{ canSign?: boolean; operations?: boolean }> = ({ canSign = false, operations = false }) => {
  const [recoverySystem, setRecoverySystem] = useState<PairedSystem | null>(null);
  const [mailSystemId, setMailSystemId] = useState('');
  const [deliverySystem, setDeliverySystem] = useState<PairedSystem | null>(null);
  const [provisioningSystem, setProvisioningSystem] = useState<PairedSystem | null>(null);
  const [directorySystem, setDirectorySystem] = useState<PairedSystem | null>(null);
  const [systems, setSystems] = useState<PairedSystem[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);

  // Modal State
  const [showPairModal, setShowPairModal] = useState(false);

  // Direct SCIM Form State
  const [targetName, setTargetName] = useState('');
  const [systemType, setSystemType] = useState('kypost');
  const [description, setDescription] = useState('');
  const [iconUrl, setIconUrl] = useState('');
  const [callbackUrl, setCallbackUrl] = useState('');
  const [bearerToken, setBearerToken] = useState('');
  const [ad, setAD] = useState<ADSettingsInput>(blankAD);
  const [groups, setGroups] = useState(false);
  const [reconcileHours, setReconcileHours] = useState(0);
  const [editing, setEditing] = useState<PairedSystem | null>(null);
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [copied, setCopied] = useState(false);

  // The connections, and for who may sign the one that belongs to the mail app. What loads is shown.
  const fetchSystems = async () => {
    const [list, linked] = await Promise.allSettled([
      apiJson('/api/admin/systems', parsePairedSystems),
      canSign ? apiJson('/api/admin/app-registry?q=kypost&limit=100&offset=0', parseAppRecordPage) : null,
    ]);
    if (list.status === 'fulfilled') setSystems(list.value);
    if (linked.status === 'fulfilled') setMailSystemId(linked.value?.items.find(a => a.clientId === 'kypost')?.systemId ?? '');
    setListError([
      list.status === 'rejected' && errorMessage(list.reason, 'Could not load connected services'),
      linked.status === 'rejected' && `Could not load the linked applications: ${errorMessage(linked.reason)}`,
    ].filter(Boolean).join(' ') || null);
  };

  useEffect(() => {
    fetchSystems();
  }, [canSign]);

  const handleTypeChange = (newType: string) => {
    setSystemType(newType);
    const meta = PRESET_METADATA[newType];
    if (meta) {
      setTargetName(meta.defaultName);
      setCallbackUrl(meta.defaultUrl);
      setDescription(meta.defaultDesc || '');
      setIconUrl(meta.defaultIcon || '');
    }
    setBearerToken('');
    setAD(blankAD);
    setFormError(null);
  };

  // Connection changes and a resync require operation-bound step-up.
  const { requestGrant, stepUpPrompt } = useStepUp();

  const handleCreateSCIMTarget = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSubmitting(true);

    try {
      if (editing) {
        const path = `/api/admin/systems/${editing.id}/connection`;
        const grant = await requestGrant(`Update the connection for '${editing.name}'?`, `PUT ${path}`);
        await apiRequest(path, { method: 'PUT', stepUpToken: grant, body: JSON.stringify({ systemType, bearerToken, groups, reconcileHours }) });
        handleCloseModal();
        return;
      }
      if (systemType === 'active_directory') {
        const created = await createActiveDirectory(targetName.trim(), ad, requestGrant);
        handleCloseModal();
        setDirectorySystem(created.system);
        return;
      }
      const grant = await requestGrant(
        `Connecting '${targetName.trim() || 'this system'}' sends directory accounts to this service.`, 'POST /api/admin/systems');
      const data = await apiJson('/api/admin/systems', parseCreatedSystem, {
        method: 'POST',
        stepUpToken: grant,
        body: JSON.stringify({
          name: targetName.trim(),
          systemType,
          bearerToken: systemType === 'scim' ? bearerToken : undefined,
          description: description.trim() || undefined,
          iconUrl: iconUrl.trim() || undefined,
          callbackUrl: callbackUrl.trim(),
        }),
      });

      setBearerToken('');
      if (data.bearerToken) setCreatedToken(data.bearerToken);
      else handleCloseModal();
      fetchSystems();
    } catch (err) {
      if (isCancelled(err)) return;
      setFormError(errorMessage(err, 'Failed to connect SCIM service'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleOpenModal = () => {
    setEditing(null);
    setShowPairModal(true);
    handleTypeChange('kypost');
    setCreatedToken(null);
    setFormError(null);
  };

  const handleCloseModal = () => {
    setShowPairModal(false);
    setEditing(null);
    setBearerToken('');
    setAD(blankAD);
    setGroups(false);
    setReconcileHours(0);
    setCreatedToken(null);
    fetchSystems();
  };

  const handleTriggerResync = async (s: PairedSystem) => {
    try {
      const n = await resyncApp(s, requestGrant);
      alert(`Resync queued for '${s.name}': ${n.active} active, ${n.inactive} inactive, ${n.deleted} deleted, ${n.erased} erased.`);
      fetchSystems();
    } catch (err) {
      if (isCancelled(err)) return;
      alert(errorMessage(err, 'Failed to trigger resync'));
    }
  };

  const handleDeleteSystem = async (s: PairedSystem) => {
    if (!confirm(`Disconnect and remove '${s.name}' from ${names.account} Suite sync?`)) return;

    try {
      const grant = await requestGrant(`Disconnecting '${s.name}' stops all account replication to it.`, `DELETE /api/admin/systems/${s.id}`);
      await apiRequest(`/api/admin/systems/${s.id}`, { method: 'DELETE', stepUpToken: grant });
      fetchSystems();
    } catch (err) {
      if (isCancelled(err)) return;
      alert(errorMessage(err, 'Failed to disconnect system'));
    }
  };

  const copyCreatedToken = () => {
    if (createdToken) {
      navigator.clipboard.writeText(createdToken);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  const isCustomOrGeneric = systemType === 'scim' || systemType === 'suite_webhook';
  const openConnection = (s: PairedSystem) => {
    if (s.systemType === 'active_directory') { setDirectorySystem(s); return; }
    setEditing(s); setSystemType(s.systemType === 'scim' ? 'scim' : '');
    setTargetName(s.name); setCallbackUrl(s.callbackUrl); setDescription(s.description ?? ''); setIconUrl(s.iconUrl ?? '');
    setBearerToken(''); setGroups(s.groupsEnabled); setReconcileHours(s.reconcileHours); setCreatedToken(null); setFormError(null); setShowPairModal(true);
  };
  const testConnection = async (s: PairedSystem) => {
    try {
      await apiRequest(`/api/admin/systems/${s.id}/test`, { method: 'POST' });
      alert(s.systemType === 'active_directory' ? 'LDAPS bind and OU search succeeded. This does not verify write permissions or the DC agent.'
        : 'SCIM Users lookup succeeded. This does not verify write permissions or provisioning.');
    } catch (err) { alert(errorMessage(err, 'Connection test failed')); }
  };

  return (
    <div className="admin-page">
      {stepUpPrompt}
      <div className="page-header">
        <div>
          <h1 className="page-title">{operations ? 'Operations' : 'Suite sync'}</h1>
          {operations && <p>Repairs for the account changes this server sends to each app.</p>}
        </div>
        {!operations && <button className="primary-btn sm" onClick={handleOpenModal}>
          <Plus size={14} />
          <span>Connect service</span>
        </button>}
      </div>
      {listError && <div className="alert-box error" role="alert">{listError}<button className="secondary-btn sm" onClick={fetchSystems}>Retry</button></div>}

      <RefusedRemovals />
      {deliverySystem && <SyncDeliveries key={deliverySystem.id} system={deliverySystem} onClose={() => setDeliverySystem(null)} />}
      {directorySystem && <ActiveDirectoryPanel key={directorySystem.id} system={directorySystem} onClose={() => setDirectorySystem(null)} onTest={() => testConnection(directorySystem)} />}
      {recoverySystem && <RecoveryExport key={recoverySystem.id} system={recoverySystem} onClose={() => setRecoverySystem(null)} />}
      {provisioningSystem && <ProvisioningState key={provisioningSystem.id} system={provisioningSystem} onClose={() => setProvisioningSystem(null)} />}
      <div className="table-card">
        <table className="admin-table systems-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Type</th>
              {!operations && <th>Destination URL</th>}
              <th>Sync status</th>
              <th>Last synced</th>
              <th className="text-right"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {systems?.length === 0 ? (
              <tr>
                <td colSpan={operations ? 5 : 6} className="text-center py-5 text-muted">
                  {operations ? 'No app is connected yet.' : <>No downstream services connected yet. Click <strong>Connect service</strong> to connect a service.</>}
                </td>
              </tr>
            ) : (
              systems?.map((s) => (
                <tr key={s.id}>
                  <td data-label="Name">
                    <div className="cell-with-icon">
                      {s.iconUrl ? (
                        <img
                          src={s.iconUrl}
                          alt=""
                          className="system-icon"
                          onError={(e) => {
                            e.currentTarget.style.display = 'none';
                          }}
                        />
                      ) : (
                        <span className="system-icon" aria-hidden="true"><Globe size={13} /></span>
                      )}
                      <div className="cell-body">
                        <span className="cell-title">{s.name}</span>
                        {s.description && <span className="cell-meta">{s.description}</span>}
                      </div>
                    </div>
                  </td>
                  <td data-label="Type">
                    <span className="font-mono badge-type">{s.systemType}</span>
                  </td>
                  {!operations && <td data-label="Destination URL"><UrlCell values={[s.callbackUrl]} /></td>}
                  <td data-label="Sync status" className="cell-badges">
                    {s.groupsEnabled && <span className="badge-type">Groups</span>}
                    {needsReview(s) && <span className="ky-status" data-ky-status="warning">Protocol review required — delivery paused</span>}
                    {s.provisioningHold && <span className="ky-status" data-ky-status="warning">Held after a restore — reconcile to resume delivery</span>}
                    {!needsReview(s) && s.status === 'active' && (
                      <span className="ky-status" data-ky-status="success">
                        <CheckCircle size={12} aria-hidden="true" /> Active
                      </span>
                    )}
                    {s.status === 'failing' && (
                      <span className="ky-status" data-ky-status="danger">
                        <AlertTriangle size={12} aria-hidden="true" /> Failing
                      </span>
                    )}
                    {s.status === 'disabled' && (
                      <span className="ky-status">
                        Disabled
                      </span>
                    )}
                  </td>
                  <td data-label="Last synced" className="tabular">
                    {s.lastSyncedAt ? <span className="cell-stack">
                      {new Date(s.lastSyncedAt).toLocaleDateString()}
                      <span className="cell-meta">{new Date(s.lastSyncedAt).toLocaleTimeString()}</span>
                    </span> : 'Pending'}
                  </td>
                  <td data-label="Actions" className="text-right">
                    <SystemRowActions
                      system={s}
                      onConnection={operations ? undefined : () => openConnection(s)}
                      onDeliveries={() => setDeliverySystem(s)}
                      onProvisioning={() => setProvisioningSystem(s)}
                      onTest={() => testConnection(s)}
                      onResync={() => handleTriggerResync(s)}
                      onRecovery={canSign && signsRecovery(s, mailSystemId) ? () => setRecoverySystem(s) : undefined}
                      onDelete={operations ? undefined : () => handleDeleteSystem(s)}
                    />
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Connect SCIM Target Modal */}
      {showPairModal && (
        <Modal title={editing ? 'Configure connection' : 'Connect service'} onClose={handleCloseModal}>

          {createdToken ? (
            <div className="modal-body text-center">
              <div className="alert-box success">
                <CheckCircle size={16} />
                <span>SCIM Target connected successfully!</span>
              </div>
              <div className="form-group mt-3 text-left">
                <label className="form-label">Generated webhook signing secret</label>
                <div className="pin-box">
                  <span className="pairing-token-text font-mono">{createdToken}</span>
                  <button className="secondary-btn sm mt-2" onClick={copyCreatedToken}>
                    {copied ? <Check size={13} /> : <Copy size={13} />}
                    <span>{copied ? 'Copied token' : 'Copy signing secret'}</span>
                  </button>
                </div>
                <span className="muted" style={{ fontSize: '0.75rem', marginTop: '0.35rem', display: 'block' }}>
                  Configure this secret in the downstream suite webhook verifier. {names.account} signs requests and never sends the secret in Authorization.
                </span>
              </div>
              <div className="modal-footer mt-4">
                <button className="primary-btn" onClick={handleCloseModal}>
                  Done
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleCreateSCIMTarget} className="modal-body">
              {formError && <div className="alert-box error sm">{formError}</div>}

              <div className="form-group">
                <label className="form-label">Product / Service Type</label>
                <select
                  className="form-select"
                  value={systemType}
                  onChange={(e) => editing ? setSystemType(e.target.value) : handleTypeChange(e.target.value)}
                  disabled={editing?.systemType === 'scim'}
                  autoFocus
                >
                  {editing && <option value="">Select the protocol used by this service</option>}
                  {!editing && <>
                  <option value="kypost">{names.mail} (IMAP Mail & Security)</option>
                  <option value="kypasswords">KyPasswords (Password Vault)</option>
                  <option value="kybookmarks">KyBookmarks (Encrypted Bookmarks)</option>
                  <option value="kynotes">{names.notes} (Encrypted Notes)</option>
                  </>}
                  <option value="scim">Generic SCIM 2.0 (Nextcloud, OwnCloud, etc.)</option>
                  <option value="suite_webhook">Custom signed suite webhook</option>
                  {!editing && <option value="active_directory">Active Directory (LDAPS)</option>}
                </select>
              </div>

              <div className="form-group">
                <label className="form-label">Target name</label>
                <input
                  type="text"
                  className="form-input"
                  placeholder={`e.g. ${names.mail}`}
                  disabled={editing !== null}
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  required
                  autoFocus
                />
              </div>

              {isCustomOrGeneric && !editing && (
                <>
                  <div className="form-group">
                    <label className="form-label">Description (Optional)</label>
                    <input
                      type="text"
                      className="form-input"
                      placeholder="e.g. Self-hosted storage & productivity suite"
                      value={description}
                      onChange={(e) => setDescription(e.target.value)}
                    />
                  </div>

                  <div className="form-group">
                    <label className="form-label">Custom icon or image URL (optional)</label>
                    <input
                      type="url"
                      className="form-input font-mono"
                      placeholder="https://example.com/logo.svg"
                      value={iconUrl}
                      onChange={(e) => setIconUrl(e.target.value)}
                    />
                  </div>
                </>
              )}

              {systemType === 'active_directory' && <ADFields value={ad} onChange={setAD} passwordSet={false} />}
              {systemType !== 'active_directory' && <div className="form-group">
                <label className="form-label">{systemType === 'scim' ? 'SCIM Base URL' : 'Signed webhook URL'}</label>
                <input
                  type="url"
                  className="form-input font-mono"
                  placeholder="https://mail.example.com/scim/v2"
                  disabled={editing !== null}
                  value={callbackUrl}
                  onChange={(e) => setCallbackUrl(e.target.value)}
                  required
                />
                <span className="muted" style={{ fontSize: '0.75rem', marginTop: '0.25rem', display: 'block' }}>
                  {systemType === 'scim' ? 'Uses the target’s user IDs for updates and deactivation. Requires externalId filtering, PUT, and PATCH support.' : 'Sends signed SCIM user bodies to this exact webhook URL.'}
                </span>
              </div>}

              {systemType === 'scim' && <div className="form-group">
                <label className="form-label" htmlFor="scim-bearer">Bearer token issued by the target service</label>
                <input id="scim-bearer" className="form-input" type="password" autoComplete="new-password" value={bearerToken} onChange={(e) => setBearerToken(e.target.value)} required={editing?.systemType !== 'scim'} maxLength={8192} />
                <span className="muted">{editing?.systemType === 'scim' ? 'Leave blank to keep the current token.' : 'Stored encrypted. The saved token is never displayed.'}</span>
              </div>}
              {systemType === 'scim' && <div className="form-group">
                <label><input type="checkbox" checked={groups} onChange={(e) => setGroups(e.target.checked)} /> Deliver SCIM Groups: assigned groups and their in-scope members</label>
                <span className="muted">Only for targets that support the Groups resource. Turning this off leaves remote groups in place.</span>
              </div>}
              {systemType === 'scim' && <div className="form-group">
                <label className="form-label" htmlFor="scim-reconcile">Scheduled repair every N hours (0 = off)</label>
                <input id="scim-reconcile" className="form-input" type="number" min={0} max={720} step={1} value={reconcileHours} onChange={(e) => setReconcileHours(Math.min(720, Math.max(0, Math.trunc(Number(e.target.value) || 0))))} />
                <span className="muted">Each run lists the target's Users (and Groups when enabled), compares managed accounts with effective access, and queues repairs. An incomplete listing never deactivates anyone.</span>
              </div>}
              <div className="alert-box info sm" style={{ marginBottom: '1.25rem' }}>
                <Key size={14} />
                <span>{systemType === 'active_directory' ? 'After connecting, issue an agent token for the DC agent from this connector’s settings.' : systemType === 'scim' ? 'Use an HTTPS SCIM base URL and the service’s provisioning token.' : editing ? 'The existing webhook signing secret will be retained.' : `${names.account} generates a signing secret shown once after connection.`}</span>
              </div>

              <div className="modal-footer">
                <button type="button" className="secondary-btn" onClick={handleCloseModal}>
                  Cancel
                </button>
                <button type="submit" className="primary-btn" disabled={submitting || !systemType}>
                  {submitting ? <RefreshCw className="spin" size={14} /> : <span>{editing ? 'Save connection' : 'Connect service'}</span>}
                </button>
              </div>
            </form>
          )}
        </Modal>
      )}
    </div>
  );
};

/** Every row action behind one quiet ⋯ menu, so the table keeps one narrow actions column. */
export const SystemRowActions: React.FC<{
  system: PairedSystem;
  /** Absent on a hosted server, like onDelete: its rollout makes the connections. */
  onConnection?: () => void;
  onDeliveries: () => void;
  onProvisioning: () => void;
  onTest: () => void;
  onResync: () => void;
  /** Absent where there is nothing to sign, or nobody who may. */
  onRecovery?: () => void;
  onDelete?: () => void;
}> = ({ system: s, onConnection, onDeliveries, onProvisioning, onTest, onResync, onRecovery, onDelete }) => {
  const menuId = useId();
  const review = needsReview(s);
  const refusal = recoveryRefusal(s);
  return (
    <div className="row-actions">
      <button type="button" className="icon-btn sm" popoverTarget={menuId} aria-label={`More actions for ${s.name}`}>
        <MoreHorizontal size={16} aria-hidden="true" />
      </button>
      <div id={menuId} popover="auto" className="row-actions-menu" role="group" aria-label={`More actions for ${s.name}`} onClickCapture={event => {
        if (event.target instanceof Element && event.target.closest('button')) event.currentTarget.hidePopover();
      }}>
        {onConnection && (review || s.systemType === 'scim' || s.systemType === 'active_directory') && <button type="button" className="row-action" onClick={onConnection}>
          <Settings size={15} aria-hidden="true" />{review ? 'Review connection' : s.systemType === 'active_directory' ? 'Directory settings' : 'Connection settings'}
        </button>}
        <button type="button" className="row-action" onClick={onDeliveries}>
          <History size={15} aria-hidden="true" />Deliveries
        </button>
        <button type="button" className="row-action" onClick={onProvisioning}>
          <Users size={15} aria-hidden="true" />Provisioning
        </button>
        {(s.systemType === 'scim' || s.systemType === 'active_directory') && <button type="button" className="row-action" onClick={onTest}>
          <PlugZap size={15} aria-hidden="true" />Test connection
        </button>}
        <button type="button" className="row-action" disabled={review} onClick={onResync} title={deletesPeople(s) ? resyncDeletes : 'Send every account again'}>
          <Send size={15} aria-hidden="true" />Resync directory
        </button>
        {onRecovery && <button type="button" className="row-action" disabled={refusal !== ''} onClick={onRecovery}>
          <FileKey size={15} aria-hidden="true" />{refusal ? `Sign for a recovery: ${refusal}` : 'Sign for a recovery'}
        </button>}
        {onDelete && <button type="button" className="row-action danger" onClick={onDelete}>
          <Trash2 size={15} aria-hidden="true" />Disconnect
        </button>}
      </div>
    </div>
  );
};
