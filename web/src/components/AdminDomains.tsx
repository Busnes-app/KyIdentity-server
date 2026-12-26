import React, { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, apiJson, apiRequest, errorMessage, isRecord } from '../api';
import { day, parseEnabled, parseStaffDomains, reviewReason, StaffDomain, StaffDomains, StaffOverride, StaffReview, validCase } from '../customDomains';
import { Modal } from './Modal';
import { PageHead } from './PageHead';
import { isCancelled, useStepUp } from './StepUpPrompt';

const PATH = '/api/admin/custom-domains';
const STATES: Record<string, [string, 'success' | 'warning' | 'danger']> = {
  pending: ['Waiting for proof', 'warning'], verified: ['Verified', 'success'], lapsed: ['Proof missing', 'warning'],
  releasing: ['Being released', 'danger'], removed: ['Released', 'warning'],
};
const State: React.FC<{ state: string }> = ({ state }) => {
  const [word, tone] = STATES[state] ?? [state, 'warning'];
  return <span className="ky-status" data-ky-status={tone}>{word}</span>;
};
const CASE_HELP = 'Up to 40 letters, digits, /, # or -, with at least one digit. Never a name or an address.';

const CaseField: React.FC<{ id: string; value: string; onChange: (v: string) => void }> = ({ id, value, onChange }) => (
  <div className="form-group"><label className="form-label" htmlFor={id}>Case reference</label>
    <input id={id} className="form-input" autoComplete="off" spellCheck={false} maxLength={40} value={value} aria-describedby={`${id}-help`} onChange={e => onChange(e.target.value)} />
    <p id={`${id}-help`} className="text-muted text-sm">{CASE_HELP}</p></div>
);

export const ReviewCard: React.FC<{ review: StaffReview; onEnd: (d: StaffDomain) => void }> = ({ review: r, onEnd }) => (
  <li className="domain-record">
    <div className="domain-record-head"><h3>{r.display}</h3>{r.seenAt && <span className="text-muted text-sm">Since {day(r.seenAt)}</span>}</div>
    <p className="text-sm">{reviewReason(r.reason)}</p>
    <dl className="connection-details">
      <dt>Asks for it</dt><dd>{r.orgName} <State state={r.state} /> <button type="button" className="secondary-btn sm" aria-label={`End the claim of ${r.orgName} on ${r.display}`} onClick={() => onEnd(r)}>End claim</button></dd>
      {r.holders.map(h => <React.Fragment key={h.id}><dt>Holds {h.display}</dt><dd>{h.orgName} <State state={h.state} /> <button type="button" className="secondary-btn sm" aria-label={`Release ${h.display} from ${h.orgName}`} onClick={() => onEnd(h)}>Release</button></dd></React.Fragment>)}
    </dl>
  </li>
);

export const EndDomain: React.FC<{ domain: StaffDomain; busy: boolean; error: string | null; onClose: () => void; onConfirm: (caseRef: string) => void }> = ({ domain: d, busy, error, onClose, onConfirm }) => {
  const [caseRef, setCaseRef] = useState('');
  const ok = validCase(caseRef);
  return (
    <Modal title={d.state === 'pending' ? `End the claim on ${d.display}?` : `Release ${d.display}?`} onClose={onClose}>
      <form className="modal-body" onSubmit={e => { e.preventDefault(); if (ok && !busy) onConfirm(caseRef); }}>
        <p>{d.state === 'pending'
          ? `${d.orgName} loses this request and its record stops counting. It can ask again with a new record.`
          : d.state === 'removed' ? `The hold for ${d.orgName} ends, so the other organisation can take the domain.`
          : `Mail for this domain stops for everybody at ${d.orgName}. Stored mail stays. Another organisation can then take the domain if it can prove it.`}</p>
        {error && <div className="alert-box error" role="alert">{error}</div>}
        <CaseField id="end-case" value={caseRef} onChange={setCaseRef} />
        <div className="modal-footer"><button type="button" className="secondary-btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="primary-btn danger" disabled={!ok || busy}>{d.state === 'pending' ? 'End claim' : 'Release domain'}</button></div>
      </form>
    </Modal>
  );
};

interface StaffViewProps {
  data: StaffDomains; query: string; onEnd: (d: StaffDomain) => void; onRevoke: (o: StaffOverride) => void; onSwitch: () => void; children?: React.ReactNode;
}
/** Everything the page shows once it has read the state. */
export const StaffDomainsView: React.FC<StaffViewProps> = ({ data, query, onEnd, onRevoke, onSwitch, children }) => (
  <>
    <div role="region" className="settings-section" aria-label="Availability">
      <div className="section-header"><div className="section-title-wrap"><h2>Availability</h2>
        <span className="ky-status" data-ky-status={data.enabled ? 'success' : 'warning'}>{data.enabled ? 'On' : 'Off'}</span></div>
        <button type="button" className="secondary-btn" onClick={onSwitch}>{data.enabled ? 'Switch off' : 'Switch on'}</button></div>
      <div className="domain-body"><p className="section-desc">{data.enabled ? 'Account holders can add their own domains in Settings.' : 'Nobody can add a domain or see the page in Settings.'}</p></div>
    </div>
    <div role="region" className="settings-section" aria-label="To review">
      <div className="section-header"><div className="section-title-wrap"><h2>To review</h2></div></div>
      <div className="domain-body"><p className="section-desc">Two organisations claim the same domain. Decide with the evidence in the support case, then end the claim that is wrong.</p>
      {data.reviews.length === 0 ? <p className="list-empty">Nothing to review.</p>
        : <ul className="domain-records">{data.reviews.map(r => <ReviewCard key={r.id} review={r} onEnd={onEnd} />)}</ul>}</div>
    </div>
    <div role="region" className="settings-section" aria-label="Lookalike exceptions">
      <div className="section-header"><div className="section-title-wrap"><h2>Lookalike exceptions</h2></div></div>
      <div className="domain-body"><p className="section-desc">A domain that looks like a well-known name is refused. An exception lets one organisation add one exact domain for seven days. It never opens our own domains.</p>
      {data.overrides.length === 0 ? <p className="list-empty">No exceptions.</p> : (
        <table className="admin-table app-records-table"><thead><tr><th>Domain</th><th>Organisation</th><th>Ends</th><th><span className="sr-only">Action</span></th></tr></thead>
          <tbody>{data.overrides.map(o => <tr key={o.id}><td data-label="Domain"><code>{o.domain}</code></td><td data-label="Organisation">{o.orgName}</td>
            <td data-label="Ends">{o.inUse ? 'In use' : o.expiresAt ? day(o.expiresAt) : ''}</td>
            <td><button type="button" className="secondary-btn sm" aria-label={`Withdraw the exception for ${o.domain}`} onClick={() => onRevoke(o)}>Withdraw</button></td></tr>)}</tbody></table>)}
      {children}</div>
    </div>
    <div role="region" className="settings-section" aria-label="Domains">
      <div className="section-header"><div className="section-title-wrap"><h2>Domains</h2></div></div>
      <div className="domain-body">{data.domains.length === 0 ? <p className="list-empty">{query ? 'No organisation has this domain.' : 'No domains yet.'}</p> : (
        <table className="admin-table app-records-table"><thead><tr><th>Domain</th><th>Organisation</th><th>State</th><th>Last checked</th><th><span className="sr-only">Action</span></th></tr></thead>
          <tbody>{data.domains.map(d => <tr key={d.id}><td data-label="Domain">{d.display}</td><td data-label="Organisation">{d.orgName}</td><td data-label="State"><State state={d.state} /></td>
            <td data-label="Last checked">{d.checkedAt ? day(d.checkedAt) : 'Not yet'}</td>
            <td><button type="button" className="secondary-btn sm" aria-label={`${d.state === 'pending' ? 'End the claim on' : 'Release'} ${d.display} (${d.orgName})`} onClick={() => onEnd(d)}>{d.state === 'pending' ? 'End claim' : 'Release'}</button></td></tr>)}</tbody></table>)}</div>
    </div>
  </>
);

/** Administration, Email domains: staff only, on a hosted server. */
export const AdminDomains: React.FC = () => {
  const [data, setData] = useState<StaffDomains | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [ending, setEnding] = useState<StaffDomain | null>(null);
  const [switching, setSwitching] = useState(false);
  const [dialogError, setDialogError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [org, setOrg] = useState('');
  const [domain, setDomain] = useState('');
  const [caseRef, setCaseRef] = useState('');
  const { requestGrant, stepUpPrompt } = useStepUp();
  // Only the newest answer counts, or a slow one would show another search's rows.
  const turn = useRef(0);

  const load = useCallback(async () => {
    const mine = ++turn.current;
    try {
      const next = await apiJson(PATH + (query ? `?domain=${encodeURIComponent(query)}` : ''), parseStaffDomains);
      if (mine === turn.current) { setData(next); setError(null); }
    } catch (err) {
      if (mine === turn.current) setError(errorMessage(err, 'Could not load the domains'));
    }
  }, [query]);
  useEffect(() => { void load(); return () => { turn.current++; }; }, [load]);

  /** Runs one stepped-up change, then reads the state again. */
  const change = async (reason: string, method: string, path: string, body: unknown, done: string, fail: (text: string) => void) => {
    setBusy(true); setNotice(null); fail('');
    try {
      const stepUpToken = await requestGrant(reason, `${method} ${path.split('?')[0]}`);
      const options = { method, stepUpToken, ...(body === undefined ? {} : { body: JSON.stringify(body) }) };
      if (path === `${PATH}/settings`) await apiJson(path, parseEnabled, options);
      else if (path === `${PATH}/overrides`) await apiJson(path, v => { if (!isRecord(v) || typeof v.id !== 'string') throw new Error('Unexpected answer'); return v.id; }, options);
      else await apiRequest(path, options);
      setNotice(done);
      await load();
      return true;
    } catch (err) {
      if (err instanceof ApiError && err.code === 'domain_changed') {
        // The dialog describes a state that is gone: close it and show the new one.
        setEnding(null);
        await load();
        setError(errorMessage(err, 'This domain has changed'));
      } else if (!isCancelled(err)) fail(errorMessage(err, 'The change was not saved'));
      return false;
    } finally { setBusy(false); }
  };

  const grant = async (event: React.FormEvent) => {
    event.preventDefault();
    const name = domain.trim().toLowerCase();
    if (await change(`Allow ${name} for one organisation.`, 'POST', `${PATH}/overrides`, { org_id: org.trim(), domain: name, case_reference: caseRef }, `Exception for ${name} added. It ends after seven days.`, t => setError(t || null))) {
      setOrg(''); setDomain(''); setCaseRef('');
    }
  };

  return (
    <div>
      <PageHead title="Email domains" lede="Customers’ own domains for email: claims to review, exceptions for lookalike names, and who holds what." />
      <div className="settings-page">
        {error && <div className="alert-box error" role="alert">{error}{data === null && <button type="button" className="secondary-btn sm" onClick={() => void load()}>Try again</button>}</div>}
        {notice && <div className="alert-box success" role="status">{notice}</div>}
        {data === null && !error && <p role="status">Loading…</p>}
        <form className="list-toolbar" role="search" onSubmit={e => { e.preventDefault(); const next = search.trim(); if (next === query) void load(); else setQuery(next); }}>
          <input className="form-input list-toolbar-search" aria-label="Find a domain" placeholder="Find a domain" autoCapitalize="none" spellCheck={false} maxLength={253} value={search} onChange={e => setSearch(e.target.value)} />
          <button type="submit" className="secondary-btn">Find</button>
          {query && <button type="button" className="secondary-btn" onClick={() => { setSearch(''); setQuery(''); }}>Show all</button>}
        </form>
        {data && <StaffDomainsView data={data} query={query} onEnd={d => { setDialogError(null); setEnding(d); }} onSwitch={() => { setDialogError(null); setSwitching(true); }}
          onRevoke={o => void change(`Withdraw the exception for ${o.domain}.${o.inUse ? ' The domain stops sending mail.' : ''}`, 'DELETE', `${PATH}/overrides/${o.id}?in_use=${o.inUse}`, undefined, `Exception for ${o.domain} withdrawn.`, t => setError(t || null))}>
          <form className="domain-exception" aria-labelledby="override-title" onSubmit={e => void grant(e)}>
            <h3 id="override-title">Add an exception</h3>
            <div className="form-group"><label className="form-label" htmlFor="override-domain">Exact domain</label>
              <input id="override-domain" className="form-input" autoCapitalize="none" autoComplete="off" spellCheck={false} maxLength={253} value={domain} onChange={e => setDomain(e.target.value)} /></div>
            <div className="form-group"><label className="form-label" htmlFor="override-org">Organisation ID</label>
              <input id="override-org" className="form-input" autoComplete="off" spellCheck={false} maxLength={64} value={org} onChange={e => setOrg(e.target.value)} /></div>
            <CaseField id="override-case" value={caseRef} onChange={setCaseRef} />
            <button type="submit" className="primary-btn" disabled={busy || !domain.trim() || !org.trim() || !validCase(caseRef)}>Add exception</button>
          </form>
        </StaffDomainsView>}
      </div>
      {ending && <EndDomain domain={ending} busy={busy} error={dialogError} onClose={() => setEnding(null)} onConfirm={ref => void (async () => {
        if (await change(ending.state === 'pending' ? `End the claim on ${ending.display}.` : `Release ${ending.display} from ${ending.orgName}.`, 'POST', `${PATH}/${ending.id}/end`, { state: ending.state, case_reference: ref },
          ending.state === 'pending' ? `The claim on ${ending.display} has ended.` : `${ending.display} has been released.`, t => setDialogError(t || null))) setEnding(null);
      })()} />}
      {switching && data && <Modal title={data.enabled ? 'Switch custom domains off?' : 'Switch custom domains on?'} onClose={() => setSwitching(false)}>
        <div className="modal-body">
          <p>{data.enabled ? 'Account holders can no longer add or manage domains. Domains that are already verified stay with their organisations.' : 'Every account holder can then add domains, up to the limit of the plan. Do this only after the test with a real domain.'}</p>
          {dialogError && <div className="alert-box error" role="alert">{dialogError}</div>}
          <div className="modal-footer"><button type="button" className="secondary-btn" onClick={() => setSwitching(false)}>Cancel</button>
            <button type="button" className={`primary-btn${data.enabled ? ' danger' : ''}`} disabled={busy} onClick={() => void (async () => {
              const enabled = !data.enabled;
              if (await change(enabled ? 'Switch custom email domains on.' : 'Switch custom email domains off.', 'PUT', `${PATH}/settings`, { enabled }, enabled ? 'Custom domains are on.' : 'Custom domains are off.', t => setDialogError(t || null))) setSwitching(false);
            })()}>{data.enabled ? 'Switch off' : 'Switch on'}</button></div>
        </div>
      </Modal>}
      {stepUpPrompt}
    </div>
  );
};
