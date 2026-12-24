import React, { useEffect, useId, useRef, useState } from 'react';
import { Access, SessionInventory, User } from '../types';
import { DelegationEditor } from './DelegationEditor';
import { ApiError, apiJson, apiRequest, errorMessage } from '../api';
import { isCancelled, useStepUp } from './StepUpPrompt';
import { Modal } from './Modal';
import { describeInstant, instantFromLocal, localInputValue, localZone } from '../instant';
import { parseAccountLink, parseDeletedUsers, parseMailSettings, parseSessionInventory, parseUserDirectory, parseUsers } from '../parsers';
import type { AccountLink, DeletedUser, MemberApp } from '../types';
import { DeletedUsers, EarlierDeletions, deletionQuestion } from './DeletedUsers';
import { SessionList } from './SessionList';
import { OffboardingView } from './OffboardingView';
import { PageHead } from './PageHead';
import { names } from '../brand';
import { Users, Search, Plus, RefreshCw, KeyRound, LogOut, Trash2, Edit, CheckCircle, Monitor, UserX, Link, Clock, UserCog, MoreHorizontal, Mail } from 'lucide-react';

export interface UserFilter { query: string; role: 'all' | 'admin' | 'user'; status: 'all' | 'active' | 'pending' | 'disabled' | 'deleted' }
const NO_FILTER: UserFilter = { query: '', role: 'all', status: 'all' };

/** A case-insensitive match on account, name or email, plus the role. */
const matches = (u: Pick<User, 'username' | 'displayName' | 'email' | 'role'>, { query, role }: UserFilter) => {
  const q = query.trim().toLowerCase();
  return (!q || [u.username, u.displayName, u.email].some(v => v?.toLowerCase().includes(q))) && (role === 'all' || u.role === role);
};

/** The toolbar's view of the list. Deleted accounts are a list of their own (DeletedUsers). */
export function filterUsers(users: readonly User[], filter: UserFilter): User[] {
  const { status } = filter;
  return users.filter(u => matches(u, filter) &&
    (status === 'all' || (u.pending ? 'pending' : u.status === 'active' ? 'active' : 'disabled') === status));
}

/** What the create request sends: every offered app the administrator left ticked. */
export const chosenApps = (apps: readonly MemberApp[], withheld: readonly string[]): string[] =>
  apps.filter(a => a.everyone || !withheld.includes(a.id)).map(a => a.id);

const DISABLING_ENDS = 'Disabling signs this person out of every app, disconnects their computers and phones, and ends the tokens they made for AI agents, bots and services. Enabling the account again does not bring these back.';

/** The apps a new member of a hosted organisation can open, all ticked to begin with. */
export const MemberAppsField: React.FC<{ apps: readonly MemberApp[]; withheld: readonly string[]; unavailable: boolean; disabled: boolean; onChange: (withheld: string[]) => void }> = ({ apps, withheld, unavailable, disabled, onChange }) => (
  <fieldset className="form-group">
    <legend className="form-label">Apps</legend>
    {unavailable && <p className="text-muted">The new member gets no apps automatically, because this server’s billing portal client is not set up. Assign apps with Manage access under App connections.</p>}
    {!unavailable && apps.length === 0 && <p className="text-muted">No apps are enabled for this organisation yet.</p>}
    {apps.map(a => (
      <div key={a.id}><label>
        <input type="checkbox" checked={a.everyone || !withheld.includes(a.id)} disabled={disabled || a.everyone}
          onChange={e => onChange(e.target.checked ? withheld.filter(id => id !== a.id) : [...withheld, a.id])} />{' '}
        {a.name || a.id}{a.everyone && ' (open to every member)'}
      </label></div>
    ))}
    {apps.length > 0 && <p className="text-muted">The new member can open the ticked apps. To change this later, use Manage access under App connections.</p>}
  </fieldset>
);

export const AdminUsers: React.FC<{ access?: Access; onManageGroups: (user: User) => void }> = ({ access, onManageGroups }) => {
  // Buttons hide as a convenience only; the server refuses what the actor may not do.
  const full = Boolean(access?.admin);
  const [users, setUsers] = useState<User[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  // Rows with a revoke, reset or delete in flight.
  const [busyIds, setBusyIds] = useState<ReadonlySet<string>>(new Set());
  const [delegating, setDelegating] = useState<User | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [showEditModal, setShowEditModal] = useState(false);
  const [selectedUser, setSelectedUser] = useState<User | null>(null);
  const [sessionsUser, setSessionsUser] = useState<User | null>(null);
  const [inventory, setInventory] = useState<SessionInventory>({ sessions: [], apps: [], logouts: [] });
  // Whose sessions are on screen, so a late response for another user is dropped.
  const sessionsFor = useRef<string | null>(null);
  // Kept as id and name, not a User, so the view survives the row's deletion.
  const [offboarding, setOffboarding] = useState<{ id: string; username: string } | null>(null);
  // An issued activation or reset link, shown once for hand-over or mailing.
  const [issued, setIssued] = useState<{ user: User; link: AccountLink } | null>(null);
  const [mailConfigured, setMailConfigured] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  // Set only for a hosted customer org: the suite domains its mailbox addresses may use.
  const [mailboxDomains, setMailboxDomains] = useState<string[] | undefined>(undefined);
  // Also only for a hosted customer org: what a new member gets, less what is unticked.
  const [memberApps, setMemberApps] = useState<MemberApp[] | undefined>(undefined);
  const [appsUnavailable, setAppsUnavailable] = useState(false);
  const [withheld, setWithheld] = useState<string[]>([]);
  // Set only for a hosted server's staff: whose name must change, and that names can be edited.
  const [staffNamesToChange, setStaffNamesToChange] = useState<string[] | undefined>(undefined);
  const [mailboxUser, setMailboxUser] = useState<User | null>(null);
  const [mailboxValue, setMailboxValue] = useState('');
  // Mail can't move a mailbox yet, so the server refuses a new sign-in email for somebody who
  // uses Mail. Offered is true once it said that this can be confirmed; confirmed is the checkbox.
  const [mailOffered, setMailOffered] = useState(false);
  const [mailConfirmed, setMailConfirmed] = useState(false);
  const [filter, setFilter] = useState<UserFilter>(NO_FILTER);
  const shown = users ? filterUsers(users, filter) : [];
  const [deleted, setDeleted] = useState<{ users: DeletedUser[]; earlier: number }>({ users: [], earlier: 0 });
  const showDeleted = filter.status === 'deleted';
  const shownDeleted = deleted.users.filter(u => matches(u, filter));

  // Form State
  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<'user' | 'admin'>('user');
  const [status, setStatus] = useState<'active' | 'disabled'>('active');
  const [endsAt, setEndsAt] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const fetchUsers = async () => {
    try {
      const directory = await apiJson('/api/admin/users', parseUserDirectory);
      setUsers(directory.users);
      setMailboxDomains(directory.mailboxDomains);
      setMemberApps(directory.memberApps);
      setAppsUnavailable(directory.memberAppsUnavailable);
      setStaffNamesToChange(directory.staffNamesToChange);
      if (full) setDeleted(await apiJson('/api/admin/deleted-users', parseDeletedUsers));
      setListError(null);
    } catch (err) {
      setListError(errorMessage(err, 'Could not load users'));
    }
  };

  // A cancelled step-up is not a failure; anything else is reported.
  const rowAction = async (id: string, failure: string, action: () => Promise<void>) => {
    setBusyIds((ids) => new Set(ids).add(id));
    try {
      await action();
    } catch (err) {
      if (!isCancelled(err)) alert(errorMessage(err, failure));
    } finally {
      setBusyIds((ids) => { const next = new Set(ids); next.delete(id); return next; });
    }
  };

  // Creating, editing, resetting MFA for, or deleting an account are all things a stolen
  // session must not be able to do on its own, so each one re-proves the operator first.
  const { requestGrant, stepUpPrompt } = useStepUp();

  useEffect(() => {
    fetchUsers();
    // Mail settings are an administrator read; a delegate gets manual links only.
    if (full) apiJson('/api/admin/mail', parseMailSettings).then((m) => setMailConfigured(m.configured)).catch(() => setMailConfigured(false));
  }, [full]);

  // A link is minted server-side and returned once; mailing it mints a fresh one that
  // retires the shown link, so nothing shown here stays valid behind the owner's back.
  const issueLink = async (u: User, send: boolean) => {
    const kind = u.pending ? 'activation' : 'reset';
    const path = `/api/admin/users/${u.id}/${kind}-link`;
    try {
      const grant = await requestGrant(`${send ? 'Mailing' : 'Issuing'} ${kind === 'activation' ? 'an activation' : 'a reset'} link for '${u.username}' lets whoever holds it set the password.`, `POST ${path}`);
      const link = await apiJson(path, parseAccountLink, { method: 'POST', stepUpToken: grant, body: JSON.stringify({ send }) });
      setCopiedLink(false);
      setIssued({ user: u, link });
    } catch (err) {
      if (isCancelled(err)) return;
      alert(errorMessage(err, `Failed to issue the ${kind} link`));
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSubmitting(true);

    try {
      const grant = await requestGrant(
        `Creating '${username || 'a new account'}' adds an account to this directory` +
          (role === 'admin' ? ', with administrator rights.' : '.') + ' It stays pending until its owner sets a password through the activation link.', 'POST /api/admin/users');
      const created = await apiJson('/api/admin/users', (v) => parseUsers({ users: [(v as { user: unknown }).user] })[0]!, {
        method: 'POST',
        body: JSON.stringify({ username, displayName, email, role, status, ...(memberApps && role === 'user' && { apps: chosenApps(memberApps, withheld) }) }),
        stepUpToken: grant,
      });
      setShowCreateModal(false);
      resetForm();
      fetchUsers();
      if (created.pending) await issueLink(created, false);
    } catch (err) {
      if (isCancelled(err)) return;
      if (err instanceof ApiError && err.code === 'apps_changed') void fetchUsers();
      setFormError(errorMessage(err, 'Failed to create user'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleUpdateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedUser) return;
    setFormError(null);
    setSubmitting(true);

    try {
      const grant = await requestGrant(
        `Changing '${selectedUser.username}' can alter their role or access.`, `PUT /api/admin/users/${selectedUser.id}`);
      await apiRequest(`/api/admin/users/${selectedUser.id}`, {
        method: 'PUT',
        body: JSON.stringify({ ...(staffNamesToChange && { username }), displayName, email, role, status, endsAt: instantFromLocal(endsAt) ?? '', mailAddressConfirmed: mailConfirmed }),
        stepUpToken: grant,
      });
      setShowEditModal(false);
      resetForm();
      fetchUsers();
    } catch (err) {
      if (isCancelled(err)) return;
      if (err instanceof ApiError && err.code === 'mail_address_in_use') setMailOffered(true);
      setFormError(errorMessage(err, 'Failed to update user'));
    } finally {
      setSubmitting(false);
    }
  };

  const resetForm = () => {
    setUsername('');
    setDisplayName('');
    setEmail('');
    setRole('user');
    setStatus('active');
    setWithheld([]);
    setSelectedUser(null);
    setFormError(null);
  };

  const openEditModal = (u: User) => {
    setSelectedUser(u);
    // The page can't change an upstream email otherwise; SCIM is refused with the same reason.
    setMailOffered(Boolean(u.sourceConnectorId) && !mailboxDomains || Boolean(u.emailUnsettled));
    setMailConfirmed(false);
    setUsername(u.username);
    setDisplayName(u.displayName || u.username);
    setEmail(u.email);
    setRole(u.role);
    setStatus(u.status || 'active');
    setEndsAt(localInputValue(u.endsAt));
    setShowEditModal(true);
  };

  const openMailbox = (u: User) => {
    setFormError(null);
    setMailboxValue(u.mailboxAddress ?? '');
    setMailboxUser(u);
  };

  const handleMailbox = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!mailboxUser) return;
    setFormError(null);
    setSubmitting(true);
    const path = `/api/admin/users/${mailboxUser.id}/mailbox-address`;
    try {
      const grant = await requestGrant(`Setting the mailbox address of '${mailboxUser.username}' decides where their hosted mail goes.`, `PUT ${path}`);
      await apiRequest(path, { method: 'PUT', body: JSON.stringify({ mailboxAddress: mailboxValue }), stepUpToken: grant });
      setMailboxUser(null);
      fetchUsers();
    } catch (err) {
      if (isCancelled(err)) return;
      setFormError(errorMessage(err, 'Failed to set the mailbox address'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetMFA = async (u: User) => {
    if (!confirm(`Are you sure you want to reset MFA for '${u.username}'? This will revoke active sessions and require re-enrollment. Phone apps keep their data: if a phone was lost, use Revoke sessions as well.`)) return;

    // The server fails closed rather than reporting an unearned success, so a failure
    // message means nothing was changed.
    await rowAction(u.id, 'Failed to reset MFA', async () => {
      const grant = await requestGrant(
        `Resetting MFA for '${u.username}' removes every factor protecting that account.`, `POST /api/admin/users/${u.id}/reset-mfa`);
      const out = await apiRequest(`/api/admin/users/${u.id}/reset-mfa`, { method: 'POST', stepUpToken: grant });
      // A customer's MFA reset by staff needs a second staff administrator (two-person rule).
      if ((out as { status?: string }).status === 'approval_required') {
        alert(`Reset requested for ${u.username}. Another staff administrator must reset MFA for this account within 24 hours to approve it.`);
        return;
      }
      alert(`MFA reset successfully for ${u.username}`);
      fetchUsers();
    });
  };

  // Session and app revocation stay step-up free on purpose: shrinking access during an
  // incident must not wait on a second prompt. The server audits each one.
  const loadSessions = async (u: User) => {
    try {
      const next = await apiJson(`/api/admin/users/${u.id}/sessions`, parseSessionInventory);
      if (sessionsFor.current === u.id) setInventory(next);
    } catch (err) {
      if (sessionsFor.current === u.id) alert(errorMessage(err, 'Failed to load sessions'));
    }
  };

  const openSessions = (u: User) => {
    sessionsFor.current = u.id;
    setInventory({ sessions: [], apps: [], logouts: [] });
    setSessionsUser(u);
    loadSessions(u);
  };

  const closeSessions = () => {
    sessionsFor.current = null;
    setSessionsUser(null);
  };

  const revokeFor = async (u: User, path: string, method: 'DELETE' | 'POST', failure: string) => {
    try {
      await apiRequest(path, { method });
      loadSessions(u);
    } catch (err) {
      alert(errorMessage(err, failure));
    }
  };

  const handleRevokeSessions = async (u: User) => {
    if (!confirm(`Revoke all active sessions for '${u.username}'? Their apps close too. Computers and phones they linked to ${names.drive} must be linked again. Their tokens for AI agents, bots and services stop working.`)) return;

    await rowAction(u.id, 'Failed to revoke sessions', async () => {
      await apiRequest(`/api/admin/users/${u.id}/revoke-sessions`, { method: 'POST' });
      alert(`Sessions revoked for ${u.username}`);
      if (sessionsFor.current === u.id) loadSessions(u);
    });
  };

  const handleDeleteUser = async (u: User) => {
    if (!confirm(deletionQuestion(u.username, Boolean(u.pending)))) return;

    await rowAction(u.id, 'Failed to delete user', async () => {
      const grant = await requestGrant(`Deleting '${u.username}' ends their access to every app now.`, `DELETE /api/admin/users/${u.id}`);
      await apiRequest(`/api/admin/users/${u.id}`, { method: 'DELETE', stepUpToken: grant });
      fetchUsers();
      setOffboarding({ id: u.id, username: u.username });
    });
  };

  const eraseEarlier = async () => {
    if (!confirm('Erase the data of everybody who was deleted with an earlier version, in all apps? This can\'t be undone.')) return;

    await rowAction('earlier', 'Failed to erase the data', async () => {
      const path = '/api/admin/deleted-users/erase-earlier';
      const grant = await requestGrant('Erasing the data of deleted people cannot be undone.', `POST ${path}`);
      await apiRequest(path, { method: 'POST', stepUpToken: grant });
      fetchUsers();
    });
  };

  return (
    <div className="admin-page">
      {stepUpPrompt}
      <PageHead
        title="Users"
        lede="Every account that can sign in here, with its role and current status."
        action={full && <button
          type="button"
          className="ky-page-action"
          onClick={() => {
            resetForm();
            setShowCreateModal(true);
          }}
        >
          <Plus aria-hidden="true" />
          <span>Create user</span>
        </button>}
      />
      {listError && <div className="alert-box error" role="alert">{listError}<button className="secondary-btn sm" onClick={fetchUsers}>Retry</button></div>}

      <div className="list-toolbar" role="search" aria-label="Filter users">
        <div className="list-toolbar-search">
          <Search size={16} aria-hidden="true" />
          <input type="search" className="form-input" aria-label="Search users" placeholder="Search account, name or email"
            value={filter.query} onChange={(e) => setFilter({ ...filter, query: e.target.value })} />
        </div>
        <select className="form-select" aria-label="Role" value={filter.role} onChange={(e) => setFilter({ ...filter, role: e.target.value as UserFilter['role'] })}>
          <option value="all">All roles</option>
          <option value="admin">Administrator</option>
          <option value="user">User</option>
        </select>
        <select className="form-select" aria-label="Status" value={filter.status} onChange={(e) => setFilter({ ...filter, status: e.target.value as UserFilter['status'] })}>
          <option value="all">All statuses</option>
          <option value="active">Active</option>
          <option value="pending">Pending</option>
          <option value="disabled">Disabled</option>
          {full && <option value="deleted">Deleted</option>}
        </select>
        {users && <p className="list-toolbar-count" aria-live="polite">{showDeleted ? `${shownDeleted.length} of ${deleted.users.length} deleted accounts` : shown.length === users.length ? `${users.length} users` : `${shown.length} of ${users.length} users`}</p>}
      </div>

      <EarlierDeletions count={deleted.earlier} busy={busyIds.has('earlier')} onErase={eraseEarlier} />
      {showDeleted ? <DeletedUsers users={shownDeleted} onChanged={fetchUsers} /> : <div className="table-card">
        <table className="admin-table users-table">
          <thead>
            <tr>
              <th>Account</th>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th className="text-right"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {users && shown.length === 0 && (
              <tr>
                <td colSpan={5} className="list-no-match">
                  No users match these filters. <button type="button" className="text-btn" onClick={() => setFilter(NO_FILTER)}>Clear filters</button>
                </td>
              </tr>
            )}
            {shown.map((u) => {
              const busy = busyIds.has(u.id);
              return (
                <tr key={u.id}>
                  <td data-label="Account">
                    <span className="cell-title"><AccountName u={u} busy={busy} onEdit={full ? openEditModal : undefined} />{u.sourceConnectorId && <span className="badge-type" title={`Managed by an inbound SCIM connector (external id ${u.externalId ?? ''})`}> SCIM</span>}</span>
                    {u.displayName && u.displayName !== u.username && <span className="cell-meta font-mono">{u.username}</span>}
                  </td>
                  <td data-label="Email" className="text-muted">{u.email}{u.mailboxAddress && <span className="cell-meta">Mailbox {u.mailboxAddress}</span>}</td>
                  <td data-label="Role">
                    {u.role === 'admin' ? 'Administrator' : 'User'}
                    {staffNamesToChange?.includes(u.id) && <span className="cell-meta">User name must start with adm_</span>}
                  </td>
                  <td data-label="Status">
                    {u.pending ? (
                      <span className="ky-status" data-ky-status="warning">
                        <Clock size={12} aria-hidden="true" /> Pending
                      </span>
                    ) : u.status === 'active' ? (
                      <span className="ky-status" data-ky-status="success">
                        <CheckCircle size={12} aria-hidden="true" /> Active
                      </span>
                    ) : (
                      <span className="ky-status">
                        Disabled
                      </span>
                    )}
                    {u.endsAt && <div className="text-muted text-sm">Ends {describeInstant(u.endsAt)}</div>}
                  </td>
                  <td data-label="Actions" className="text-right">
                    <UserRowActions u={u} full={full} busy={busy} act={{
                      groups: onManageGroups, edit: openEditModal, delegate: setDelegating, resetMFA: handleResetMFA,
                      sessions: openSessions, revoke: handleRevokeSessions, link: (x) => issueLink(x, false),
                      offboarding: (x) => setOffboarding({ id: x.id, username: x.username }), remove: handleDeleteUser,
                    }} mailbox={mailboxDomains && openMailbox} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>}

      {issued && (
        <Modal title={`${issued.link.kind === 'activation' ? 'Activation link' : 'Password reset link'} for ${issued.user.username}`} onClose={() => setIssued(null)}>
          <div className="modal-body">
            {issued.link.delivery === 'email' ? (
              <p>Sent to {issued.user.email}. It expires {new Date(issued.link.expiresAt).toLocaleString()}; any earlier link no longer works.</p>
            ) : (
              <>
                <p>Hand this to {issued.user.displayName || issued.user.username} over a channel you trust. It is shown once, expires {new Date(issued.link.expiresAt).toLocaleString()}, and any earlier link no longer works.</p>
                <div className="form-group">
                  <input className="form-input font-mono" readOnly value={issued.link.link ?? ''} onFocus={(e) => e.currentTarget.select()} aria-label="Account link" />
                </div>
              </>
            )}
          </div>
          <div className="modal-footer">
            {issued.link.delivery === 'manual' && <button type="button" className="secondary-btn" onClick={() => { navigator.clipboard?.writeText(issued.link.link ?? ''); setCopiedLink(true); }}>{copiedLink ? 'Copied' : 'Copy link'}</button>}
            {issued.link.delivery === 'manual' && mailConfigured && <button type="button" className="secondary-btn" onClick={() => issueLink(issued.user, true)}>Mail a new link instead</button>}
            <button type="button" className="primary-btn" onClick={() => setIssued(null)}>Close</button>
          </div>
        </Modal>
      )}

      {offboarding && <OffboardingView userId={offboarding.id} username={offboarding.username} onClose={() => setOffboarding(null)} />}
      {delegating && <DelegationEditor user={delegating} onClose={() => setDelegating(null)} />}

      {sessionsUser && (
        <Modal title={`Sessions for ${sessionsUser.username}`} onClose={closeSessions}>
          <div className="modal-body">
            <SessionList
              sessions={inventory.sessions}
              apps={inventory.apps}
              logouts={inventory.logouts}
              onRetryLogout={(d) => revokeFor(sessionsUser, `/api/admin/users/${sessionsUser.id}/logouts/${d.id}/retry`, 'POST', 'Failed to retry sign-out notification')}
              onRevokeSession={(s) => {
                if (confirm('Sign out this session?')) revokeFor(sessionsUser, `/api/admin/users/${sessionsUser.id}/sessions/${s.id}`, 'DELETE', 'Failed to revoke session');
              }}
              onRevokeApp={(a) => {
                if (confirm(`Revoke ${a.clientName} tokens for '${sessionsUser.username}'? The app may keep its own login until it next checks in.`)) {
                  revokeFor(sessionsUser, `/api/admin/users/${sessionsUser.id}/apps/${encodeURIComponent(a.clientId)}/revoke`, 'POST', 'Failed to revoke app access');
                }
              }}
            />
          </div>
          <div className="modal-footer">
            <button type="button" className="secondary-btn" disabled={busyIds.has(sessionsUser.id)} onClick={() => handleRevokeSessions(sessionsUser)}>
              Revoke everything
            </button>
            <button type="button" className="primary-btn" onClick={closeSessions}>
              Close
            </button>
          </div>
        </Modal>
      )}

      {/* Create User Modal */}
      {showCreateModal && (
        <Modal title="Create a user" onClose={() => setShowCreateModal(false)}>
          <form onSubmit={handleCreateUser} className="modal-body">
            {formError && <div className="alert-box error sm">{formError}</div>}

            <div className="form-group">
              <label className="form-label">Username</label>
              <input
                type="text"
                className="form-input"
                placeholder="e.g. bob"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoFocus
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label">Display name</label>
              <input
                type="text"
                className="form-input"
                placeholder="e.g. Bob Builder"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label">Email</label>
              <input
                type="email"
                className="form-input"
                placeholder="bob@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="form-row">
              <div className="form-group flex-1">
                <label className="form-label">Role</label>
                <select
                  className="form-select"
                  value={role}
                  onChange={(e) => setRole(e.target.value as User['role'])}
                >
                  <option value="user">User</option>
                  <option value="admin">Administrator</option>
                </select>
              </div>
              <div className="form-group flex-1">
                <label className="form-label">Status</label>
                <select
                  className="form-select"
                  value={status}
                  onChange={(e) => setStatus(e.target.value === 'disabled' ? 'disabled' : 'active')}
                >
                  <option value="active">Active</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>
            </div>

            {memberApps && role === 'user' && <MemberAppsField apps={memberApps} withheld={withheld} unavailable={appsUnavailable} disabled={submitting} onChange={setWithheld} />}

            <div className="modal-footer">
              <button type="button" className="secondary-btn" onClick={() => setShowCreateModal(false)}>
                Cancel
              </button>
              <button type="submit" className="primary-btn" disabled={submitting}>
                {submitting ? <RefreshCw className="spin" size={14} /> : <span>Create and replicate</span>}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {mailboxUser && mailboxDomains && (
        <Modal title={`Mailbox address for ${mailboxUser.username}`} onClose={() => setMailboxUser(null)}>
          <form onSubmit={handleMailbox} className="modal-body">
            {formError && <div className="alert-box error sm" role="alert">{formError}</div>}
            <p className="text-muted">Where this person's hosted mail is delivered. It is separate from their sign-in email, which stays {mailboxUser.email}.</p>
            <div className="form-group">
              <label className="form-label" htmlFor="user-mailbox-address">Mailbox address</label>
              <input id="user-mailbox-address" type="text" className="form-input" autoComplete="off" spellCheck={false} value={mailboxValue} onChange={(e) => setMailboxValue(e.target.value)} required aria-describedby="user-mailbox-domains" />
              <p id="user-mailbox-domains" className="text-muted text-sm">
                {mailboxDomains.length ? `On one of the suite mail domains: ${mailboxDomains.join(', ')}.` : 'No suite mail domains are set yet (Administration › Suite settings).'}
                {mailboxUser.mailboxAddress && ' A change is recorded in the audit log. The address cannot be cleared.'}
              </p>
            </div>
            <div className="modal-footer">
              <button type="button" className="secondary-btn" onClick={() => setMailboxUser(null)}>Cancel</button>
              <button type="submit" className="primary-btn" disabled={submitting || !mailboxDomains.length}>
                {submitting ? <RefreshCw className="spin" size={14} /> : <span>Save address</span>}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {/* Edit User Modal */}
      {showEditModal && selectedUser && (
        <Modal title={`Edit ${selectedUser.username}`} onClose={() => setShowEditModal(false)}>
          <form onSubmit={handleUpdateUser} className="modal-body">
            {formError && <div className="alert-box error sm">{formError}</div>}
            {selectedUser.sourceConnectorId && <p className="text-muted">Name and email are managed by the upstream directory. Disabling here is an override the upstream cannot lift.</p>}

            {staffNamesToChange && <div className="form-group">
              <label className="form-label" htmlFor="edit-username">Username</label>
              <input id="edit-username" type="text" className="form-input" value={username} onChange={(e) => setUsername(e.target.value)}
                readOnly={Boolean(selectedUser.sourceConnectorId)} aria-describedby="edit-username-help" autoCapitalize="none" spellCheck={false} required />
              <p id="edit-username-help" className="text-muted text-sm">An account with administrator rights needs a user name that starts with adm_. The person signs in with the new name; their password and second factors stay.</p>
            </div>}

            <div className="form-group">
              <label className="form-label">Display name</label>
              <input
                type="text"
                className="form-input"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                readOnly={Boolean(selectedUser.sourceConnectorId)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label">Email</label>
              <input
                type="email"
                className="form-input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                readOnly={Boolean(selectedUser.sourceConnectorId) && !mailConfirmed}
                required
              />
              {mailOffered && <label>
                <input type="checkbox" checked={mailConfirmed} onChange={(e) => setMailConfirmed(e.target.checked)} />
                <span>{selectedUser.emailUnsettled
                  ? 'Another email was given for this person, and this one was kept. No links are mailed to it until you tick this: the email above is theirs.'
                  : "Change the email of somebody who uses Mail: Mail doesn't host this mailbox, or it already has the new address."}</span>
              </label>}
            </div>

            <div className="form-row">
              <div className="form-group flex-1">
                <label className="form-label">Role</label>
                <select
                  className="form-select"
                  value={role}
                  onChange={(e) => setRole(e.target.value as User['role'])}
                >
                  <option value="user">User</option>
                  <option value="admin">Administrator</option>
                </select>
              </div>
              <div className="form-group flex-1">
                <label className="form-label">Status</label>
                <select
                  className="form-select"
                  value={status}
                  onChange={(e) => setStatus(e.target.value === 'disabled' ? 'disabled' : 'active')}
                >
                  <option value="active">Active</option>
                  <option value="disabled">Disabled</option>
                </select>
              </div>
            </div>

            {status === 'disabled' && selectedUser.status === 'active' && <p className="text-muted text-sm">{DISABLING_ENDS}</p>}

            <div className="form-group">
              <label className="form-label" htmlFor="user-ends-at">Account end date (optional, {localZone()})</label>
              <input id="user-ends-at" type="datetime-local" className="form-input" value={endsAt} onChange={(e) => setEndsAt(e.target.value)} />
              {instantFromLocal(endsAt) && <p className="text-muted text-sm">Ends at {describeInstant(instantFromLocal(endsAt)!)}. The account is then disabled, not deleted. {DISABLING_ENDS}</p>}
            </div>

            <div className="modal-footer">
              <button type="button" className="secondary-btn" onClick={() => setShowEditModal(false)}>
                Cancel
              </button>
              <button type="submit" className="primary-btn" disabled={submitting}>
                {submitting ? <RefreshCw className="spin" size={14} /> : <span>Save changes</span>}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
};

type RowAction = (user: User) => void;

/** The account name is the row's way in: for a full administrator it opens Edit user (named
 *  "Edit <name>"); a delegate, who may not edit, sees plain text and uses the ⋯ menu. */
export const AccountName: React.FC<{ u: User; busy: boolean; onEdit?: RowAction }> = ({ u, busy, onEdit }) => {
  const name = u.displayName || u.username;
  if (!onEdit) return <>{name}</>;
  return <button type="button" className="cell-link" disabled={busy} onClick={() => onEdit(u)}><span className="sr-only">Edit </span>{name}</button>;
};

/** Every action stays one quiet ⋯ disclosure away, labelled; delete is set apart. Nothing renders when
 *  the viewer may act on none of them (a delegate looking at an administrator). */
export const UserRowActions: React.FC<{
  u: User; full: boolean; busy: boolean;
  act: Record<'groups' | 'edit' | 'delegate' | 'resetMFA' | 'sessions' | 'revoke' | 'link' | 'offboarding' | 'remove', RowAction>;
  /** Present only in a hosted customer org. */
  mailbox?: RowAction;
}> = ({ u, full, busy, act, mailbox }) => {
  const menuId = useId();
  if (!full && u.role === 'admin') return null;
  return (
    <div className="row-actions">
      <button type="button" className="icon-btn sm" popoverTarget={menuId} aria-label={`More actions for ${u.username}`}>
        <MoreHorizontal size={16} aria-hidden="true" />
      </button>
      <div id={menuId} popover="auto" className="row-actions-menu" role="group" aria-label={`More actions for ${u.username}`} onClickCapture={event => {
        if (event.target instanceof Element && event.target.closest('button')) event.currentTarget.hidePopover();
      }}>
        {full && <button className="row-action" onClick={() => act.groups(u)} aria-label={`Manage groups for ${u.username}`}>
          <Users size={15} />Groups
        </button>}
        {full && <button className="row-action" disabled={busy} onClick={() => act.edit(u)}>
          <Edit size={15} />Edit user
        </button>}
        {full && mailbox && <button className="row-action" disabled={busy} onClick={() => mailbox(u)} aria-label={`Mailbox address for ${u.username}`}>
          <Mail size={15} />Mailbox address
        </button>}
        {full && <button className="row-action" onClick={() => act.delegate(u)} aria-label={`Delegated administration for ${u.username}`}>
          <UserCog size={15} />Delegated administration
        </button>}
        <button className="row-action" disabled={busy} onClick={() => act.resetMFA(u)}>
          <KeyRound size={15} />Reset MFA
        </button>
        <button className="row-action" onClick={() => act.sessions(u)} aria-label={`Sessions and apps for ${u.username}`}>
          <Monitor size={15} />Sessions and apps
        </button>
        <button className="row-action" disabled={busy} onClick={() => act.revoke(u)}>
          <LogOut size={15} />Revoke sessions
        </button>
        <button className="row-action" onClick={() => act.link(u)} aria-label={`${u.pending ? 'Activation' : 'Password reset'} link for ${u.username}`}>
          <Link size={15} />{u.pending ? 'Activation link' : 'Password reset link'}
        </button>
        <button className="row-action" onClick={() => act.offboarding(u)} aria-label={`Offboarding status for ${u.username}`}>
          <UserX size={15} />Offboarding status
        </button>
        {full && <button className="row-action danger" disabled={busy} onClick={() => act.remove(u)}>
          <Trash2 size={15} />Delete user
        </button>}
      </div>
    </div>
  );
};
