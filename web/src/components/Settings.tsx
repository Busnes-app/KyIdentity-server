import React from 'react';
import { User } from '../types';
import { SETTINGS_SECTIONS, SettingsSection } from '../route';
import { PageHead } from './PageHead';
import { DeviceSettings } from './DeviceSettings';
import { Appearance } from './Appearance';
import { Keyring } from './Keyring';
import { EraseAccount } from './EraseAccount';
import { EmailDomains } from './EmailDomains';
import { names } from '../brand';

const INTRO: Record<SettingsSection, React.ReactNode> = {
  account: <>Your password, passkeys and codes, and where you are signed in. Phones that approve sign-ins are under <a href="#/settings/devices">Phones &amp; apps</a>.</>,
  devices: `Pair ${names.auth} on a phone to approve sign-ins with a tap. A phone you allow can also sign you in to suite apps.`,
  keyring: 'Manage the browsers, passkeys and Emergency Kit that unlock your suite keys.',
  domains: 'Use your own domain for email. Add it here, then copy the records below into the DNS settings at the company where you bought the domain.',
  appearance: 'Pick a palette and how it handles light and dark. Match system switches with your device’s setting; Light or Dark keeps one. Your choice applies straight away and is saved in this browser only.',
};

/** Settings: the page head, one tab per section, then the open section. */
export const Settings: React.FC<{ section: SettingsSection; user: User; onUserUpdate: () => void; waitingBrowsers?: number }> = ({ section, user, onUserUpdate, waitingBrowsers = 0 }) => {
  const keyringEligible = user.keyringEligible ?? (user.role === 'user');
  if (section === 'keyring' && !keyringEligible) section = 'account';
  if (section === 'domains' && !user.customDomains) section = 'account';
  const label = SETTINGS_SECTIONS.find(([id]) => id === section)![1];
  return (
    <>
      <PageHead title="Settings" lede={`Your account, the phones that approve your sign-ins, and how ${names.account} looks.`} />
      <nav className="ky-settings-tabs settings-tabs-wrap" aria-label="Settings sections">
        {SETTINGS_SECTIONS.filter(([id]) => (id !== 'keyring' || keyringEligible) && (id !== 'domains' || user.customDomains)).map(([id, name]) => (
          <a key={id} className="ky-nav-item" href={`#/settings/${id}`} aria-current={id === section ? 'page' : undefined}>{name}
            {id === 'keyring' && waitingBrowsers > 0 && <> <span className="ky-status" data-ky-status="warning">{waitingBrowsers} waiting</span></>}</a>
        ))}
      </nav>
      {/* Not a <section>: the pre-bundle /css/styles.css pads every section like a landing page. */}
      <div role="region" aria-label={label}>
        <p className="settings-intro">{INTRO[section]}</p>
        {section === 'appearance' && <Appearance />}
        {section === 'keyring' && <Keyring key={user.id} userID={user.id} username={user.username} />}
        {section === 'domains' && <EmailDomains key={user.id} />}
        {(section === 'account' || section === 'devices') && <DeviceSettings key={section} section={section} user={user} onUserUpdate={onUserUpdate} />}
        {section === 'account' && user.securityNotice && <div className="settings-page security-page"><section className="settings-section" aria-label="Security notice"><div className="section-header"><div className="section-title-wrap"><h2>Security notice</h2></div></div><p className="text-sm">{user.securityNotice}</p></section></div>}
        {section === 'account' && <EraseAccount key={user.id} />}
      </div>
    </>
  );
};
