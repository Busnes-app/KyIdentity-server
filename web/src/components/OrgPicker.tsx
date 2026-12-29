import { backupState, OrgLimits } from './OrgLimits';
import { AdminEnrollmentPolicies } from './AdminEnrollmentPolicies';
import { PageHead } from './PageHead';
import React, { useEffect, useState } from 'react';
import { ApiError, apiJson, errorMessage, isRecord, setStaffOrg } from '../api';

/** One org in the staff finder (GET /api/admin/orgs). */
export interface StaffOrg {
  id: string;
  name: string;
  kind: string;
  status: string;
  billingRef: string;
  seatsUsed: number;
  maxSeats: number;
}

export function parseStaffOrgs(value: unknown): StaffOrg[] {
  if (!isRecord(value) || !Array.isArray(value.orgs)) throw new Error('Org list is malformed');
  return value.orgs.map(o => {
    if (!isRecord(o) || typeof o.id !== 'string' || typeof o.name !== 'string' || typeof o.kind !== 'string' || typeof o.status !== 'string' ||
      typeof o.billingRef !== 'string' || typeof o.seatsUsed !== 'number' || typeof o.maxSeats !== 'number') {
      throw new Error('Org list is malformed');
    }
    return { id: o.id, name: o.name, kind: o.kind, status: o.status, billingRef: o.billingRef, seatsUsed: o.seatsUsed, maxSeats: o.maxSeats };
  });
}

/**
 * What the last restore still holds, and the organisations apps report that this server doesn't
 * have (GET /api/admin/restore-holds). Each list is a first part of its number.
 */
export interface RestoreHolds {
  held: number;
  orgs: { id: string; name: string; status: string; reason: string }[];
  unknown: number;
  unknownOrgs: { id: string; app: string; usedBytes: number; lastSeen: number }[];
}

export function parseRestoreHolds(value: unknown): RestoreHolds {
  if (!isRecord(value) || typeof value.held !== 'number' || !Array.isArray(value.orgs) || typeof value.unknown !== 'number' || !Array.isArray(value.unknown_orgs)) throw new Error('Restore list is malformed');
  return {
    held: value.held,
    orgs: value.orgs.map(o => {
      if (!isRecord(o) || typeof o.id !== 'string' || typeof o.name !== 'string' || typeof o.status !== 'string' || typeof o.status_reason !== 'string') {
        throw new Error('Restore list is malformed');
      }
      return { id: o.id, name: o.name, status: o.status, reason: o.status_reason };
    }),
    unknown: value.unknown,
    unknownOrgs: value.unknown_orgs.map(o => {
      if (!isRecord(o) || typeof o.id !== 'string' || typeof o.app !== 'string' || typeof o.used_bytes !== 'number' || typeof o.last_seen !== 'number') {
        throw new Error('Restore list is malformed');
      }
      return { id: o.id, app: o.app, usedBytes: o.used_bytes, lastSeen: o.last_seen };
    }),
  };
}

/** A single-tenant install answers 404 and holds nothing. */
export async function loadRestoreHolds(load: () => Promise<RestoreHolds>): Promise<{ holds: RestoreHolds | null; error: string | null }> {
  try {
    return { holds: await load(), error: null };
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { holds: null, error: null };
    return { holds: null, error: errorMessage(err, 'Could not load what the restore holds') };
  }
}

/** Every organisation the last restore still holds or lost. RestoreHoldBox settles a held one. */
export function RestoreHoldsNotice({ holds, error }: { holds: RestoreHolds | null; error: string | null }) {
  if (error) return <div className="alert-box error" role="alert">{error}</div>;
  if (!holds || holds.held + holds.unknown === 0) return null;
  return (
    <section className="settings-card" aria-label="Organisations after a restore">
      {holds.held > 0 && <><p role="status"><strong>{holds.held} {holds.held === 1 ? 'organisation is' : 'organisations are'} held after a restore.</strong> Each stays closed until you settle it: find it by its ID, then open its section on seats, storage and restore hold. Nothing in it is deleted meanwhile.</p>
      <details className="policy-note">
        <summary>{holds.orgs.length < holds.held ? `First ${holds.orgs.length} of ${holds.held} held organisations` : 'Held organisations'}</summary>
        <ul>{holds.orgs.map(o => <li key={o.id}>{o.name} <code>{o.id}</code>: {backupState(o.status, o.reason)} in the backup</li>)}</ul>
      </details></>}
      {holds.unknown > 0 && <details className="policy-note">
        <summary>Apps report {holds.unknown} {holds.unknown === 1 ? 'organisation' : 'organisations'} this server doesn’t know</summary>
        <p>After a restore, they were probably created after the backup. Compare the IDs with billing’s list, and keep their data in the apps: missing here doesn’t mean deleted. Creating one again gives it a new ID.</p>
        <ul>{holds.unknownOrgs.map(o => <li key={`${o.id} ${o.app}`}><code>{o.id}</code> · {o.app}: {o.usedBytes.toLocaleString()} bytes · last noted {new Date(o.lastSeen * 1000).toLocaleString()}</li>)}</ul>
        {new Set(holds.unknownOrgs.map(o => o.id)).size < holds.unknown && <p>Only the first {holds.unknownOrgs.length} reports are shown.</p>}
      </details>}
    </section>
  );
}

/**
 * The first selection: the first org the finder answers (the staff org). A single-tenant
 * install answers 404, and any other failure is shown, but both leave no selection to
 * make (org ''), so the admin pages still render and answer for themselves. `denied` is an
 * account outside the staff organisation, for which no admin page can answer.
 */
export async function initialOrg(load: () => Promise<StaffOrg[]>): Promise<{ org: StaffOrg | null; error: string | null; denied?: true }> {
  try {
    const orgs = await load();
    return orgs[0] ? { org: orgs[0], error: null } : { org: null, error: 'No staff organisation found.' };
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { org: null, error: null };
    const error = errorMessage(err, 'Could not load organisations');
    return err instanceof ApiError && err.status === 403 ? { org: null, error, denied: true } : { org: null, error };
  }
}

const label = (o: StaffOrg) => `${o.name}${o.kind === 'staff' ? ' (staff)' : ''}${o.status === 'active' ? '' : `, ${o.status}`}`;

/**
 * The staff org selector (multi-tenant). It starts in the staff org, and staff find another
 * by its ID, billing reference or a member's exact email. A single-tenant install answers
 * 404 and the picker shows nothing. onReady gets the selected org's ID ('' when there is no
 * selection to make, see initialOrg), and fires again on every change. A hosted server gives the
 * finder a page of its own (`hosted`) and names the selection on the pages it applies to; there
 * onReady never fires for an account outside the staff organisation, so no page opens for one.
 */
export function OrgPicker({ onReady, canEdit = false, hosted }: { onReady: (org: string) => void; canEdit?: boolean; hosted?: HostedPages }) {
  const [denied, setDenied] = useState(false);
  const [current, setCurrent] = useState<StaffOrg | null>(null);
  const [query, setQuery] = useState('');
  const [found, setFound] = useState<StaffOrg[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [restore, setRestore] = useState<{ holds: RestoreHolds | null; error: string | null }>({ holds: null, error: null });

  const loadHolds = async () => {
    if (canEdit) setRestore(await loadRestoreHolds(() => apiJson('/api/admin/restore-holds', parseRestoreHolds)));
  };

  const select = (o: StaffOrg) => {
    setStaffOrg(o.id);
    setCurrent(o);
    setFound(null);
    setQuery('');
    onReady(o.id);
  };

  // canEdit follows the signed-in account, which may still be loading when the picker appears.
  useEffect(() => {
    void loadHolds();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [canEdit]);

  useEffect(() => {
    void initialOrg(() => apiJson('/api/admin/orgs', parseStaffOrgs)).then(({ org, error, denied }) => {
      if (org) {
        select(org);
        return;
      }
      if (denied && hosted) {
        setDenied(true);
        return;
      }
      setError(error);
      onReady('');
    });
    return () => setStaffOrg('');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const search = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      setFound(await apiJson(`/api/admin/orgs?q=${encodeURIComponent(query.trim())}`, parseStaffOrgs));
    } catch (err) {
      setError(errorMessage(err, 'Could not search organisations'));
    } finally {
      setBusy(false);
    }
  };

  if (denied) return <NotStaff />;
  const notice = <RestoreHoldsNotice holds={restore.holds} error={restore.error} />;
  if (hosted && hosted.tab !== 'admin-orgs') {
    return <>{notice}{ORG_PAGES.includes(hosted.tab) && <CurrentOrg org={current} error={error} onChange={() => hosted.open('admin-orgs')} />}</>;
  }

  return (
    <>{hosted && <PageHead title="Organisations" lede="Find a customer, then work in that organisation." />}
    {notice}
    <OrgPickerView summarised={!!hosted} current={current} found={found} error={error} busy={busy} query={query}
      onQuery={setQuery} onSearch={search} onSelect={select} />
    {hosted && current && <OrgSummary org={current} pages={hosted.pages.filter(p => ORG_PAGES.includes(p.tab))} open={hosted.open} />}
    {canEdit && current?.kind === 'customer' && <div key={current.id}>
      <details className="policy-note"><summary>Organisation seats, storage, restore hold and block</summary><OrgLimits onSettled={status => { setCurrent(value => value?.id === current.id ? { ...value, status } : value); void loadHolds(); }} /></details>
      <details className="policy-note"><summary>Organisation MFA policy</summary><AdminEnrollmentPolicies org /></details>
    </div>}</>
  );
}

/** The staff pages this person may open on a hosted server, and the current one. */
export interface HostedPages {
  tab: string;
  pages: { tab: string; label: string }[];
  open: (tab: string) => void;
}

/** Pages that show one organisation; the others cover the whole server. */
const ORG_PAGES = ['admin-users', 'admin-groups', 'admin-audit', 'admin-alerts'];

export function NotStaff() {
  return (
    <div className="alert-box error" role="alert">
      <p>Your account isn’t in this server’s staff organisation, so it can’t open the administration pages. Ask a staff administrator for access.</p>
    </div>
  );
}

export function CurrentOrg({ org, error, onChange }: { org: StaffOrg | null; error: string | null; onChange: () => void }) {
  return (
    <section className="org-bar" aria-label="Organisation">
      {error && <div className="alert-box error" role="alert">{error}</div>}
      <p role="status">{org ? <>Working in <strong>{label(org)}</strong></> : 'No organisation selected'}</p>
      <button type="button" className="secondary-btn sm" onClick={onChange}>{org ? 'Change' : 'Find an organisation'}</button>
    </section>
  );
}

const STATUS: Record<string, string> = { active: 'Active', suspended: 'Suspended', deletion_scheduled: 'Scheduled for deletion' };

export function OrgSummary({ org, pages, open }: { org: StaffOrg; pages: HostedPages['pages']; open: (tab: string) => void }) {
  return (
    <section className="settings-card" aria-label="Selected organisation">
      <h2>{org.name}</h2>
      <dl className="connection-details">
        <dt>Organisation ID</dt><dd><code>{org.id}</code></dd>
        <dt>Type</dt><dd>{org.kind === 'staff' ? 'Staff' : 'Customer'}</dd>
        <dt>Status</dt><dd>{STATUS[org.status] ?? org.status}</dd>
        <dt>Seats</dt><dd>{org.maxSeats ? `${org.seatsUsed} of ${org.maxSeats} used` : `${org.seatsUsed} used, no limit set`}</dd>
        {org.billingRef && <><dt>Billing reference</dt><dd><code>{org.billingRef}</code></dd></>}
      </dl>
      <div className="action-buttons-wrap">
        {pages.map(p => <button key={p.tab} type="button" className="secondary-btn" onClick={() => open(p.tab)}>{p.label}</button>)}
      </div>
    </section>
  );
}

interface OrgPickerViewProps {
  /** OrgSummary shows the selection below, so its line here is for screen readers only. */
  summarised?: boolean;
  current: StaffOrg | null;
  found: StaffOrg[] | null;
  error: string | null;
  busy: boolean;
  query: string;
  onQuery: (value: string) => void;
  onSearch: (event: React.FormEvent) => void;
  onSelect: (org: StaffOrg) => void;
}

export function OrgPickerView({ summarised, current, found, error, busy, query, onQuery, onSearch, onSelect }: OrgPickerViewProps) {
  if (!current && !error && !busy && found === null) return null;

  return (
    <section className="settings-card" aria-label="Organisation">
      {current && <p role="status" className={summarised ? 'sr-only' : undefined}>Working in <strong>{label(current)}</strong> <code>{current.id}</code></p>}
      {error && <div className="alert-box error" role="alert">{error}</div>}
      <form onSubmit={onSearch} className="form-row org-find">
        <label htmlFor="org-search">Find an organisation</label>
        <input id="org-search" className="form-input" value={query} disabled={busy} autoCapitalize="none" spellCheck={false}
          placeholder="Org ID, billing reference or a member's exact email" onChange={e => onQuery(e.target.value)} />
        <button type="submit" className="secondary-btn" disabled={busy}>Find</button>
      </form>
      {found && (found.length === 0 ? <p>No organisation matches.</p> : (
        <ul className="org-results">
          {found.map(o => (
            <li key={o.id}>
              {label(o)} · {o.seatsUsed}{o.maxSeats ? ` of ${o.maxSeats}` : ''} seats{o.billingRef && ` · ${o.billingRef}`}{' '}
              <button type="button" className="secondary-btn" disabled={o.id === current?.id} onClick={() => onSelect(o)}>Work in this org</button>
            </li>
          ))}
        </ul>
      ))}
    </section>
  );
}
