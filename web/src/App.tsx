import { LoginLoader } from './LoginLoader';
import { profile } from './brand';
import React, { useEffect, useReducer, useState } from 'react';
import { User, canAdminister } from './types';
import { apiJson, isSignedOut, logout } from './api';
import { parseMe } from './parsers';
import { nextSession } from './session';
import { Sidebar, adminSections, isHosted, pageAccess } from './components/Sidebar';
import { LoginView } from './components/LoginView';
import { UserDashboard } from './components/UserDashboard';
import { SecondFactorSetup } from './components/SecondFactorSetup';
import { useFirstSignIn } from './firstSignIn';
import { Settings } from './components/Settings';
import { RecoveryNotice } from './components/RecoveryNotice';
import { ExportOnly } from './components/EraseAccount';
import { SettingsSection, hashFor, tabFromHash } from './route';
import { AdminAppRegistry } from './components/AdminAppRegistry';
import { AdminEnrollmentPolicies } from './components/AdminEnrollmentPolicies';
import { AdminGroups } from './components/AdminGroups';
import { AdminUsers } from './components/AdminUsers';
import { AdminSystems } from './components/AdminSystems';
import { SyncStatus } from './components/SyncStatus';
import { PageRefusal } from './components/PageRefusal';
import { AdminClients } from './components/AdminClients';
import { AdminAudit } from './components/AdminAudit';
import { AdminBackup } from './components/AdminBackup';
import { AdminMail } from './components/AdminMail';
import { AdminBranding } from './components/AdminBranding';
import { AdminDomains } from './components/AdminDomains';
import { AdminSuiteSettings } from './components/AdminSuiteSettings';
import { AdminSCIM } from './components/AdminSCIM';
import { AdminAccessRequests } from './components/AdminAccessRequests';
import { AdminAlerts } from './components/AdminAlerts';
import { OrgPicker } from './components/OrgPicker';
import { AccountLinkView } from './components/AccountLinkView';
import { HostedPasskeySignup } from './components/HostedPasskeySignup';
import { PasswordChangeRequired } from './components/PasswordChangeRequired';
import { LicenseFooter } from './components/LicenseFooter';
import { LegalFooter } from './components/LegalFooter';
import { SessionUnavailable } from './components/SessionUnavailable';
import { DeviceApproval } from './components/DeviceApproval';
import { KeyringHandoff } from './components/KeyringHandoff';
import { SEEN_RESET_PATH, SeenHeadsReset } from './components/SeenHeadsReset';
import { TransferPrompt } from './components/TransferPrompt';
import { RefreshCw } from 'lucide-react';

/** An export-only session sees its export screen on every path but the keyring handoff,
 * which it may read to open an app's export (Vault keyring design §5.4). */
export function exportOnlyPage(user: User, path: string, exportScreen: React.ReactElement) {
  return path === '/keyring-handoff' ? <KeyringHandoff user={user} /> : exportScreen;
}

export const App: React.FC = () => {
  const [session, updateSession] = useReducer(nextSession, { kind: 'signedOut' });
  const currentUser = session.kind === 'signedIn' ? session.user : null;
  const [loading, setLoading] = useState(true);
  const [activeTab, setTab] = useState(() => tabFromHash(window.location.hash));
  const [groupUser, setGroupUser] = useState<User | null>(null);
  const [waitingBrowsers, setWaitingBrowsers] = useState(0);
  const [logoutFailed, setLogoutFailed] = useState(false);
  const first = useFirstSignIn();
  // The org staff work in (multi-tenant); '' when there is none to choose, null until known.
  const [staffOrg, setStaffOrgState] = useState<string | null>(null);

  // The view lives in the URL hash, so links and the back button work.
  const setActiveTab = (tab: string) => {
    if (window.location.hash === hashFor(tab)) setTab(tab);
    else window.location.hash = hashFor(tab);
  };
  useEffect(() => {
    if (window.location.pathname === '/enroll-passkey') return;
    const sync = () => {
      const tab = tabFromHash(window.location.hash);
      // A moved or unknown hash is rewritten in place, not added to history.
      if (window.location.hash && window.location.hash !== hashFor(tab)) history.replaceState(null, '', hashFor(tab));
      if (tab !== 'admin-groups') setGroupUser(null);
      setTab(tab);
    };
    sync();
    window.addEventListener('hashchange', sync);
    return () => window.removeEventListener('hashchange', sync);
  }, []);

  // Link pages need no session and must not wait for one.
  const linkKind = window.location.pathname === '/activate' ? 'activation' : window.location.pathname === '/reset' ? 'reset' : null;

  // Only a 401 signs this browser out. Any other failure keeps whoever is signed in, and with
  // nobody yet shows a retry screen rather than sign-in over a session that may be live.
  const checkSession = async () => {
    try {
      updateSession({ kind: 'signedIn', user: await apiJson('/api/auth/me', parseMe) });
    } catch (err) {
      if (isSignedOut(err)) {
        first.forget();
        updateSession({ kind: 'signedOut' });
      } else {
        updateSession({ kind: 'unavailable' });
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    checkSession();

    const handleUnauthorized = () => {
      setLogoutFailed(false);
      first.forget();
      updateSession({ kind: 'signedOut' });
    };

    window.addEventListener('kyidentity:unauthorized', handleUnauthorized);
    window.addEventListener('kyidentity:enrollment-required',checkSession);
    window.addEventListener('kyidentity:password-change-required',checkSession);
    return () => {window.removeEventListener('kyidentity:unauthorized', handleUnauthorized);window.removeEventListener('kyidentity:enrollment-required',checkSession);window.removeEventListener('kyidentity:password-change-required',checkSession);};
  }, []);

  // The sign-in screen appears only once the server has ended the session: on a shared
  // computer, a signed-out look over a live cookie hands the account to the next person.
  const handleLogout = async () => {
    if (!(await logout())) {
      setLogoutFailed(true);
      return;
    }
    setLogoutFailed(false);
    first.forget();
    updateSession({ kind: 'signedOut' });
    setActiveTab('dashboard');
  };
  // A new second factor counts from the next sign-in, so this session ends and that one starts.
  const signInAgain = async (user: User) => {
    if (!(await first.restart(user))) return false;
    setLogoutFailed(false);
    updateSession({ kind: 'signedOut' });
    setActiveTab('dashboard');
    return true;
  };
  const logoutAlert = logoutFailed && <div className="alert-box error" role="alert"><p>Sign-out did not reach the server, so this browser is still signed in. Check the connection and sign out again.</p></div>;

  if (window.location.pathname === '/enroll-passkey') return <HostedPasskeySignup />;

  if (loading) {
    if (profile !== 'ky') return <LoginLoader />;
    return (
      <div className="loading-screen">
        <RefreshCw className="spin icon-cyan" size={32} />
        <p className="loading-text">Checking your session</p>
      </div>
    );
  }

  if (linkKind) return <AccountLinkView kind={linkKind}
    // Only where nobody is signed in: a link opened beside a live session never replaces it.
    onActivated={linkKind === 'activation' && session.kind === 'signedOut' ? (credentials) => {
      window.history.replaceState(null, '', '/');
      first.activated(credentials);
    } : undefined} />;

  if (session.kind === 'unavailable') {
    return <SessionUnavailable onRetry={() => { setLoading(true); void checkSession(); }} />;
  }

  if (!currentUser || (window.location.pathname === '/login' && new URLSearchParams(window.location.search).has('interaction'))) {
    return <LoginView initial={first.initial} onLoginSuccess={(u, credentials) => { setLogoutFailed(false); first.signedIn(u, credentials); updateSession({ kind: 'signedIn', user: u }); checkSession(); }} />;
  }

  if (currentUser.enrollment && (currentUser.enrollment.restricted || first.offer)) {
    return <>{logoutAlert}<SecondFactorSetup user={currentUser} credentials={first.held}
      onReady={() => signInAgain(currentUser)} onSignOut={handleLogout}
      onSkip={currentUser.enrollment.restricted ? undefined : first.forget} /></>;
  }

  if (currentUser.passwordChangeRequired) {
    return <>{logoutAlert}<PasswordChangeRequired user={currentUser} onLogout={handleLogout} onChanged={() => { setActiveTab('dashboard'); checkSession(); }} /></>;
  }

  // After enrollment and a required password change, which an export-only session may
  // also need before it can get a code.
  if (currentUser.enrollment?.exportOnly) {
    return exportOnlyPage(currentUser, window.location.pathname, <main className="ky-content">{logoutAlert}<ExportOnly enrollment={currentUser.enrollment} onLogout={handleLogout} /><LegalFooter /></main>);
  }

  // Workstation sign-in (RFC 8628): approve a code a computer shows.
  if (window.location.pathname === '/device') return <DeviceApproval user={currentUser} />;
  if (window.location.pathname === '/keyring-handoff') return <KeyringHandoff user={currentUser} />;
  if (window.location.pathname === SEEN_RESET_PATH) return <SeenHeadsReset user={currentUser} />;

  const hosted = isHosted(currentUser);
  // Until the session check has read this person's rights, no page is refused or shown.
  const page = activeTab.startsWith('admin-') && currentUser.access ? pageAccess(currentUser, activeTab) : null;

  return (
    <div className="ky-app">
      <Sidebar
        user={currentUser}
        activeTab={activeTab}
        setActiveTab={tab => { setGroupUser(null); setActiveTab(tab); }}
        onLogout={handleLogout}
      />

      <main className="ky-content">
        {logoutAlert}
        {currentUser.enrollment?.required && !currentUser.enrollment.enrolled && <div role="status" className="alert-box"><p>Enroll a permitted MFA factor by {new Date(currentUser.enrollment.deadline*1000).toLocaleString()}. <button className="secondary-btn" onClick={()=>setActiveTab('settings/account')}>Set up MFA</button></p></div>}
        {activeTab !== 'settings/account' && <RecoveryNotice user={currentUser} onOpen={() => setActiveTab('settings/account')} />}
        {activeTab === 'dashboard' && (
          <UserDashboard
            user={currentUser}
            onNavigateToDevices={() => setActiveTab('settings/account')}
            onNavigateToConnections={!hosted && (currentUser.access?.admin || currentUser.access?.appOwner.length) ? () => setActiveTab('admin-app-registry') : undefined}
            onNavigateToAlerts={() => setActiveTab('admin-alerts')}
          />
        )}

        {activeTab.startsWith('settings/') && (
          <Settings section={activeTab.slice(9) as SettingsSection} user={currentUser} onUserUpdate={checkSession} waitingBrowsers={waitingBrowsers} />
        )}

        {page && page !== 'ok' && <PageRefusal reason={page} />}
        {(hosted ? adminSections(currentUser).length > 0 : canAdminister(currentUser.access)) && (
          <div hidden={page !== 'ok'}><OrgPicker canEdit={currentUser.access?.admin} hosted={hosted ? { tab: activeTab, pages: adminSections(currentUser).flatMap(([, items]) => items.map(([tab, label]) => ({ tab, label }))), open: setActiveTab } : undefined}
            onReady={org => { setGroupUser(null); setStaffOrgState(org); }} /></div>
        )}
        {page === 'ok' && staffOrg !== null && (
          <React.Fragment key={staffOrg}>
            {activeTab === 'admin-enrollment' && <AdminEnrollmentPolicies />}
            {activeTab === 'admin-users' && <AdminUsers access={currentUser.access} onManageGroups={user => { setGroupUser(user); setActiveTab('admin-groups'); }} />}
            {activeTab === 'admin-groups' && <AdminGroups key={groupUser?.id ?? 'all'} user={groupUser} onClearUser={() => setGroupUser(null)} />}
            {activeTab === 'admin-app-registry' && <AdminAppRegistry onManageLaunchers={() => setActiveTab('admin-launchers')} />}
            {activeTab === 'admin-launchers' && <UserDashboard key="manage-launchers" manage user={currentUser} onNavigateToDevices={() => setActiveTab('settings/account')} />}
            {activeTab === 'admin-systems' && (hosted ? <SyncStatus /> : <AdminSystems canSign={currentUser.access?.admin} />)}
            {activeTab === 'admin-operations' && <AdminSystems operations canSign={currentUser.access?.admin} />}
            {activeTab === 'admin-clients' && <AdminClients />}
            {activeTab === 'admin-audit' && <AdminAudit />}
            {activeTab === 'admin-backup' && <AdminBackup />}
            {activeTab === 'admin-mail' && <AdminMail />}
            {activeTab === 'admin-branding' && <AdminBranding />}
            {activeTab === 'admin-suite' && <AdminSuiteSettings />}
            {activeTab === 'admin-domains' && <AdminDomains />}
            {activeTab === 'admin-scim' && <AdminSCIM />}
            {activeTab === 'admin-requests' && <AdminAccessRequests />}
            {activeTab === 'admin-alerts' && <AdminAlerts access={currentUser.access} onSaved={checkSession} />}
          </React.Fragment>
        )}
        <LicenseFooter version={currentUser.version} className="ky-content-foot" />
        <LegalFooter />
        {(currentUser.keyringEligible ?? currentUser.role === 'user') &&
          <TransferPrompt userID={currentUser.id} onReview={() => setActiveTab('settings/keyring')} onBadge={setWaitingBrowsers} />}
      </main>
    </div>
  );
};
