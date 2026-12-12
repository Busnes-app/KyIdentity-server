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
