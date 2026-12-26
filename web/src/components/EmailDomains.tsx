import React, { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Copy, KeyRound, MoreHorizontal, RefreshCw, Trash2 } from 'lucide-react';
import { ApiError, apiJson, apiRequest, errorMessage } from '../api';
import {
  confirmsDomain, day, OrgDomain, parseOrgDomain, parseOrgDomains, parseRecordChecks, RecordCheck, RecordRow, recordRows, rotationText, summarize,
} from '../customDomains';
import { names } from '../brand';
import { copyText } from './AdminBackup';
import { Modal } from './Modal';
import { isCancelled, useStepUp } from './StepUpPrompt';

const PATH = '/api/user/org-domains';

/** A value to paste elsewhere. It stays selectable, so a missing clipboard loses nothing. */
const CopyValue: React.FC<{ label: string; value: string }> = ({ label, value }) => {
  const [copied, setCopied] = useState<boolean | null>(null);
  return (
    <span className="copy-value">
      <code>{value}</code>
      <button type="button" className="secondary-btn sm" aria-label={`Copy ${label}`} onClick={() => void copyText(value).then(setCopied)}>
        <Copy size={14} aria-hidden="true" />{copied ? 'Copied' : 'Copy'}
      </button>
      <span role="status" className={copied === false ? 'copy-failed' : 'sr-only'}>{copied === false ? 'Select the text and copy it yourself.' : copied ? 'Copied' : ''}</span>
    </span>
  );
};

export const DomainRecordCard: React.FC<{ row: RecordRow }> = ({ row }) => (
  <li className="domain-record">
    <div className="domain-record-head"><h3>{row.title}</h3>
      {row.badge ? <span className="ky-status" data-ky-status={row.badge}>{row.word}</span> : <span className="text-muted text-sm">{row.word}</span>}</div>
    <p className="text-sm">{row.purpose}</p>
    {row.note && <p className="text-sm"><strong>{row.note}</strong></p>}
    <dl className="connection-details">
      <dt>Type</dt><dd>{row.type}</dd>
      <dt>Name</dt><dd><CopyValue label={`the name of ${row.title}`} value={row.name} /></dd>
      <dt>Value</dt><dd><CopyValue label={`the value of ${row.title}`} value={row.value} /></dd>
      {row.found.length > 0 && <><dt>Found in your DNS</dt><dd><ul>{row.found.map((f, i) => <li key={i}><code>{f}</code></li>)}</ul></dd></>}
      {row.suggestion && <><dt>Use this instead</dt><dd><CopyValue label={`the merged value of ${row.title}`} value={row.suggestion} /></dd></>}
    </dl>
  </li>
);

interface DomainViewProps {
  domain: OrgDomain; checks: RecordCheck[] | null; checkedAt?: number; busy: boolean; notice?: { error: boolean; text: string };
  onCheck: () => void; onRotate: () => void; onRemove: () => void;
}

export const DomainView: React.FC<DomainViewProps> = ({ domain: d, checks, checkedAt, busy, notice, onCheck, onRotate, onRemove }) => {
  const menuId = useId();
  const summary = summarize(d, checks);
  const rotation = rotationText(d.mail);
  const looked = checkedAt ?? d.checkedAt;
  return (
    <div role="region" className="settings-section domain" aria-label={d.display}>
      <div className="section-header">
        <div className="section-title-wrap">
          <h2>{d.display}</h2>
          <span className="ky-status" data-ky-status={summary.badge}>{summary.word}</span>
        </div>
        <div className="row-actions">
          {d.state !== 'releasing' && <button type="button" className="secondary-btn" disabled={busy} onClick={onCheck}><RefreshCw size={15} aria-hidden="true" />{busy ? 'Checking…' : 'Check now'}</button>}
          <button type="button" className="icon-btn sm" popoverTarget={menuId} aria-label={`More actions for ${d.display}`}><MoreHorizontal size={16} aria-hidden="true" /></button>
          <div id={menuId} popover="auto" className="row-actions-menu" role="group" aria-label={`More actions for ${d.display}`} onClickCapture={event => {
            if (event.target instanceof Element && event.target.closest('button')) event.currentTarget.hidePopover();
          }}>
            {d.state === 'verified' && d.mail && <button type="button" className="row-action" onClick={onRotate}><KeyRound size={15} aria-hidden="true" />Request a new signing key</button>}
            <button type="button" className="row-action danger" onClick={onRemove}><Trash2 size={15} aria-hidden="true" />Remove domain</button>
          </div>
        </div>
      </div>
      <div className="domain-body">
        {notice && <div className={`alert-box ${notice.error ? 'error' : 'success'}`} role={notice.error ? 'alert' : 'status'}>{notice.text}</div>}
        {summary.reasons.length > 0 && <ul className="domain-reasons">{summary.reasons.map(r => <li key={r}>{r}</li>)}</ul>}
        {rotation && <p role="status">{rotation}</p>}
        <p className="text-muted text-sm">
          {looked ? `${checkedAt || d.state === 'pending' ? 'Last checked' : 'Ownership last checked'} ${new Date(looked * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}.` : 'Not checked yet.'} A new record can take a few hours to be visible.
          {d.state === 'pending' && d.expiresAt && ` Add the record before ${day(d.expiresAt)}. The other records appear once the domain is verified.`}
        </p>
        <ul className="domain-records">{recordRows(d, checks).map(row => <DomainRecordCard key={row.key} row={row} />)}</ul>
      </div>
    </div>
  );
};

/** Removing stops mail for everybody on the domain, so its name is typed first. */
export const RemoveDomain: React.FC<{ domain: OrgDomain; busy: boolean; error: string | null; onClose: () => void; onConfirm: () => void }> = ({ domain, busy, error, onClose, onConfirm }) => {
  const [typed, setTyped] = useState('');
  const ok = confirmsDomain(typed, domain);
  return (
    <Modal title={`Remove ${domain.display}?`} onClose={onClose}>
      <form className="modal-body" onSubmit={e => { e.preventDefault(); if (ok && !busy) onConfirm(); }}>
        <p>{names.mail} stops sending and receiving for this domain. Mail you already have stays in your mailboxes.</p>
        <p>Before you remove it, point the domain’s mail record at your next mail provider, or new mail will be returned to its sender. Somebody else can add the domain later if they can prove it is theirs.</p>
        {error && <div className="alert-box error" role="alert">{error}</div>}
        <div className="form-group"><label className="form-label" htmlFor="remove-domain">Type <strong>{domain.display}</strong> to confirm</label>
          <input id="remove-domain" className="form-input" autoCapitalize="none" autoComplete="off" spellCheck={false} value={typed} onChange={e => setTyped(e.target.value)} /></div>
        <div className="modal-footer"><button type="button" className="secondary-btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="primary-btn danger" disabled={!ok || busy}>Remove domain</button></div>
      </form>
    </Modal>
  );
};

type Live = { checks: RecordCheck[]; at?: number };

/** Settings, Email domains: the account holder's own domains (hosted, while switched on). */
export const EmailDomains: React.FC = () => {
  const [domains, setDomains] = useState<OrgDomain[] | null>(null);
  const [live, setLive] = useState<Record<string, Live>>({});
  const [notices, setNotices] = useState<Record<string, { error: boolean; text: string } | undefined>>({});
  const [busy, setBusy] = useState<Record<string, boolean>>({});
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [removing, setRemoving] = useState<OrgDomain | null>(null);
  const [removeError, setRemoveError] = useState<string | null>(null);
  const { requestGrant, stepUpPrompt } = useStepUp();
  const alive = useRef(true);

  const readRecords = useCallback(async (id: string) => {
    const at = Math.floor(Date.now() / 1000);
    const checks = await apiJson(`${PATH}/${id}/check-records`, parseRecordChecks, { method: 'POST' });
    if (alive.current) setLive(old => ({ ...old, [id]: { checks, at } }));
  }, []);
  const load = useCallback(async () => {
    const list = await apiJson(PATH, parseOrgDomains);
    if (alive.current) setDomains(list);
    return list;
  }, []);

  const start = useCallback(async () => {
    setError(null);
    try {
      const list = await load();
      // The first look is only a convenience: a refusal leaves "Not checked yet" and the button.
      await Promise.all(list.filter(d => d.state === 'verified' || d.state === 'lapsed').map(d => readRecords(d.id).catch(() => undefined)));
    } catch (err) {
      if (alive.current) setError(errorMessage(err, 'Could not load your domains'));
    }
  }, [load, readRecords]);
  useEffect(() => {
    alive.current = true;
    void start();
    return () => { alive.current = false; };
  }, [start]);

  const notify = (id: string, text: string, failed = false) => setNotices(old => ({ ...old, [id]: { error: failed, text } }));

  const add = async (event: React.FormEvent) => {
    event.preventDefault();
    const domain = name.trim();
    if (!domain) return;
    setAdding(true); setError(null);
    try {
      const stepUpToken = await requestGrant(`Add ${domain} to your account.`, `POST ${PATH}`);
      const added = await apiJson(PATH, parseOrgDomain, { method: 'POST', stepUpToken, body: JSON.stringify({ domain }) });
      setName('');
      setDomains(old => [...(old ?? []).filter(d => d.id !== added.id), added]);
      notify(added.id, 'Added. Now publish the record below, then choose Check now.');
    } catch (err) {
      if (!isCancelled(err)) setError(errorMessage(err, 'Could not add the domain'));
    } finally { setAdding(false); }
  };

  const check = async (d: OrgDomain) => {
    setBusy(old => ({ ...old, [d.id]: true }));
    setNotices(old => ({ ...old, [d.id]: undefined }));
    try {
      let state: OrgDomain['state'] = d.state;
      if (state !== 'verified') state = (await apiJson(`${PATH}/${d.id}/verify`, parseOrgDomain, { method: 'POST' })).state;
      if (state === 'verified' || state === 'lapsed') await readRecords(d.id);
      await load();
      if (d.state === 'pending') notify(d.id, state === 'verified' ? 'The domain is verified. Now add the other records.' : 'We could not verify the domain yet. A new record can take a few hours to be visible.', state !== 'verified');
    } catch (err) {
      notify(d.id, err instanceof ApiError && err.status === 429 ? 'You checked too soon. Wait ten seconds, then try again. If that does not help, wait a few minutes.' : errorMessage(err, 'Could not check the records'), true);
    } finally { setBusy(old => ({ ...old, [d.id]: false })); }
  };

  const rotate = async (d: OrgDomain) => {
    const path = `${PATH}/${d.id}/rotate-key`;
    try {
      const stepUpToken = await requestGrant(`Request a new signing key for ${d.display}.`, `POST ${path}`);
      await apiRequest(path, { method: 'POST', stepUpToken });
      notify(d.id, 'Requested. The change takes a few days and needs nothing from you: leave all three signing key records in place.');
      await load();
    } catch (err) {
      if (!isCancelled(err)) notify(d.id, errorMessage(err, 'Could not request a new signing key'), true);
    }
  };

  const remove = async (d: OrgDomain) => {
    const path = `${PATH}/${d.id}`;
    setBusy(old => ({ ...old, [d.id]: true })); setRemoveError(null);
    try {
      const stepUpToken = await requestGrant(`Remove ${d.display} from your account.`, `DELETE ${path}`);
      await apiRequest(path, { method: 'DELETE', stepUpToken });
      setRemoving(null);
      setDomains(old => old?.filter(x => x.id !== d.id) ?? null);
    } catch (err) {
      if (!isCancelled(err)) setRemoveError(errorMessage(err, 'Could not remove the domain'));
    } finally { setBusy(old => ({ ...old, [d.id]: false })); }
  };

  return (
    <div className="settings-page">
      <div role="region" className="settings-section" aria-label="Add a domain">
        <form className="inline-form" onSubmit={add}>
          {error && <div className="alert-box error" role="alert">{error}{domains === null && <button type="button" className="secondary-btn sm" onClick={() => void start()}>Try again</button>}</div>}
          <div className="form-row">
            <div className="form-group"><label className="form-label" htmlFor="new-domain">Add a domain</label>
              <input id="new-domain" className="form-input" placeholder="example.com" autoCapitalize="none" autoComplete="off" spellCheck={false} inputMode="url" maxLength={253} value={name} disabled={adding} onChange={e => setName(e.target.value)} /></div>
            <button type="submit" className="primary-btn" disabled={adding || name.trim() === '' || domains === null}>Add domain</button>
          </div>
        </form>
      </div>
      {domains === null && !error && <p role="status">Loading your domains…</p>}
      {domains?.length === 0 && <p className="list-empty">You have no domains of your own yet.</p>}
      {domains?.map(d => <DomainView key={d.id} domain={d} checks={live[d.id]?.checks ?? null} checkedAt={live[d.id]?.at} busy={!!busy[d.id]} notice={notices[d.id]}
        onCheck={() => void check(d)} onRotate={() => void rotate(d)} onRemove={() => { setRemoveError(null); setRemoving(d); }} />)}
      {removing && <RemoveDomain domain={removing} busy={!!busy[removing.id]} error={removeError} onClose={() => setRemoving(null)} onConfirm={() => void remove(removing)} />}
      {stepUpPrompt}
    </div>
  );
};
