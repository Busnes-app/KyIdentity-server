import { renderToStaticMarkup } from 'react-dom/server';
import { expect, it } from 'vitest';
import { parseMe } from '../parsers';
import { Settings } from './Settings';

it('uses the session eligibility for the Suite keyring tab and its direct route', () => {
  const profile = { id: 'subject', username: 'account', status: 'active' };
  for (const role of ['user', 'admin']) {
    for (const eligibility of [true, false, undefined, 'true']) {
      const user = parseMe({ ...profile, role, keyringEligible: eligibility });
      const html = renderToStaticMarkup(<Settings section="keyring" user={user} onUserUpdate={() => {}} />);
      const visible = eligibility === undefined ? role === 'user' : eligibility === true;
      expect(html.includes('href="#/settings/keyring"')).toBe(visible);
      expect(html.includes('aria-label="Suite keyring"')).toBe(visible);
    }
  }
});

it('badges the Suite keyring tab while browsers wait for approval', () => {
  const user = parseMe({ id: 'subject', username: 'account', status: 'active', role: 'user' });
  const waiting = renderToStaticMarkup(<Settings section="account" user={user} onUserUpdate={() => {}} waitingBrowsers={2} />);
  expect(waiting).toMatch(/href="#\/settings\/keyring"[^>]*>Suite keyring <span class="ky-status" data-ky-status="warning">2 waiting<\/span>/);
  expect(renderToStaticMarkup(<Settings section="account" user={user} onUserUpdate={() => {}} />)).not.toContain('waiting');
});

it('offers Email domains only when the server says so', () => {
  for (const customDomains of [true, false, undefined, 'true']) {
    const user = parseMe({ id: 'subject', username: 'account', status: 'active', role: 'user', keyringEligible: true, customDomains });
    const html = renderToStaticMarkup(<Settings section="domains" user={user} onUserUpdate={() => {}} />);
    expect(html.includes('href="#/settings/domains"')).toBe(customDomains === true);
    expect(html.includes('Add a domain')).toBe(customDomains === true);
  }
});
