import React, { Fragment, useEffect, useState } from 'react';
import { User } from '../types';
import { LicenseFooter } from './LicenseFooter';
import { useBranding } from '../branding';
import { Shield, LayoutGrid, Settings, Users, UsersRound, RefreshCw, Key, FileText, Archive, LogOut, Mail, Database, Inbox, Bell, ChevronRight, AppWindow, Palette, Globe, AtSign } from 'lucide-react';
import { names, profile } from '../brand';

interface SidebarProps {
  user: User;
  activeTab: string;
  setActiveTab: (tab: string) => void;
  onLogout: () => void;
}

type Icon = React.FC<{ size?: number; 'aria-hidden'?: boolean }>;
type Item = [tab: string, label: string, icon: Icon];
type Section = [title: string, items: Item[]];

const ACCOUNT: Item[] = [
  ['dashboard', 'Applications', LayoutGrid],
  ['settings/account', 'Settings', Settings],
];

export const ADMIN: Section[] = [
  ['Directory', [
    ['admin-users', 'Users', Users],
    ['admin-groups', 'Groups', UsersRound],
    ['admin-systems', 'Suite sync', RefreshCw],
    ['admin-scim', 'Inbound SCIM', Database],
  ]],
  ['Integrations', [
    ['admin-app-registry', 'App connections', AppWindow],
    ['admin-clients', 'OAuth clients', Key],
    ['admin-requests', 'Access requests', Inbox],
  ]],
  ['Security', [
    ['admin-enrollment', 'Sign-in policies', Shield],
    ['admin-audit', 'Audit log', FileText],
    ['admin-alerts', 'Alerts', Bell],
  ]],
  ['System', [
    ['admin-backup', 'Disaster recovery', Archive],
    ['admin-mail', 'Mail delivery', Mail],
    ['admin-branding', 'Branding', Palette],
    ['admin-suite', 'Suite settings', Globe],
    ['admin-domains', 'Email domains', AtSign],
  ]],
];

/** The shell brand: the organisation's logo and name when set (issue #145), else KyIdentity's. */
export const Brand: React.FC = () => {
  const { name, logoUrl } = useBranding();
  return (
    <div className="ky-brand" title={name ? `${name} · ${names.account}` : undefined}>
      {logoUrl
        ? <img className="brand-logo" src={logoUrl} width={28} height={28} alt="" />
        : <img className="ky-mark-stamp" src="/app-icon.png" width={28} height={28} alt="" />}
      <span>{name || names.account}</span>
    </div>
  );
};

const SignOut: React.FC<{ onLogout: () => void }> = ({ onLogout }) => (
  <button type="button" className="ky-icon-button" aria-label="Sign out" title="Sign out" onClick={onLogout}>
    <LogOut aria-hidden="true" />
  </button>
);

/** Navigation is a convenience; the server enforces every route. */
function adminSections({ access: a, keyringEligible }: User): Section[] {
  if (!a) return [];
  // Only a hosted server sends keyringEligible; its operator runs the backups there, and only
  // its staff administrators look after customers' email domains.
  if (a.admin || a.auditor) {
    const elsewhere = keyringEligible === undefined ? ['admin-domains'] : a.admin ? ['admin-backup'] : ['admin-backup', 'admin-domains'];
    return ADMIN.map(([title, items]): Section => [title, items.filter(([tab]) => !elsewhere.includes(tab))]);
  }
  const allowed = (tab: string) => (tab === 'admin-users' && a.helpdesk) || ((tab === 'admin-app-registry' || tab === 'admin-requests') && a.appOwner.length > 0);
  return ADMIN.map(([title, items]): Section => [title, items.filter(([tab]) => allowed(tab))]).filter(([, items]) => items.length > 0);
}

function roleLabel(user: User): string | null {
  if (user.role === 'admin') return 'Administrator';
  if (adminSections(user).length > 0) return 'Delegated administrator';
  return profile === 'krotri' ? null : 'Everyday account';
}

// Launcher management is reached from App connections, and every Settings tab from Settings.
const navTab = (tab: string) => (tab === 'admin-launchers' ? 'admin-app-registry' : tab.startsWith('settings/') ? 'settings/account' : tab);
const sectionOf = (sections: Section[], tab: string) => sections.find(([, items]) => items.some(([t]) => t === navTab(tab)))?.[0];

export const Sidebar: React.FC<SidebarProps> = ({ user, activeTab, setActiveTab, onLogout }) => {
  const admin = adminSections(user);
  const role = roleLabel(user);
  // Fifteen rows do not fit 1440x900 with labels, so administration sections fold on desktop,
  // one open at a time (the current item's). Phones show every item in the tab row.
  const current = sectionOf(admin, activeTab);
  const [open, setOpen] = useState(() => current ?? admin[0]?.[0] ?? '');
  useEffect(() => { if (current) setOpen(current); }, [current]);

  const items = (list: Item[], folded = false) => list.map(([tab, label, Icon]) => (
    <button
      key={tab}
      type="button"
      onClick={() => setActiveTab(tab)}
      className="ky-nav-item"
      data-folded={folded || undefined}
      aria-current={navTab(activeTab) === tab ? 'page' : undefined}
    >
      <Icon aria-hidden />
      <span>{label}</span>
    </button>
  ));

  return (
    <header className="ky-sidebar">
      <div className="ky-mobile-head">
        <Brand />
        <div className="ky-mobile-actions">
          <SignOut onLogout={onLogout} />
        </div>
      </div>
      <nav className="ky-nav" aria-label="Primary">
        <p className="ky-nav-section">Your account</p>
        {items(ACCOUNT)}
        {admin.map(([title, list]) => (
          <Fragment key={title}>
            <p className="ky-nav-section">
              <button type="button" className="ky-nav-fold" aria-expanded={open === title} data-current={current === title || undefined}
                onClick={() => setOpen(o => (o === title ? '' : title))}>
                <ChevronRight aria-hidden="true" />
                {title}
              </button>
            </p>
            {items(list, open !== title)}
          </Fragment>
        ))}
      </nav>
      <div className="ky-sidebar-foot">
        <div className="ky-user">
          <div className="ky-user-copy">
            <p className="ky-user-name">{user.username}</p>
            {role && <p className="ky-user-role">{role}</p>}
          </div>
          <div className="ky-user-actions">
            <SignOut onLogout={onLogout} />
          </div>
        </div>
        <LicenseFooter version={user.version} />
      </div>
    </header>
  );
};
