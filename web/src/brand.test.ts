import { renderToStaticMarkup } from 'react-dom/server';
import { createElement } from 'react';
import { describe, expect, it } from 'vitest';
import { brandLine, names, profile, trustText } from './brand';
import { THEME_CHOICES, storedTheme } from './theme';
import { AuthBrand } from './components/AuthFrame';
import { NO_BRANDING } from './branding';

// Each flavour as ky-launch#11 tables it. `npm test` runs this file under both profiles.
const NBSP = ' ';
const FLAVOURS = {
  ky: { account: 'KyIdentity', auth: 'KyAuth', line: 'Built on Ky Technologies.', pairs: ['Busnes', 'Matter', 'Keystone', 'Forest', 'Damson', 'Nord'], start: 'system' },
  krotri: {
    account: 'Krotri Account', auth: 'Krotri Auth', line: `Krotri, built on Ky${NBSP}Technologies.`,
    pairs: ['Heather', 'Matter', 'Keystone', 'Forest', 'Damson', 'Nord'], start: 'heather-pair',
  },
};

describe(`the ${profile} build`, () => {
  const want = FLAVOURS[profile];
  it('names its products and operator from its own profile', () => {
    expect([names.account, names.auth, brandLine]).toEqual([want.account, want.auth, want.line]);
    expect(renderToStaticMarkup(createElement(AuthBrand, { branding: NO_BRANDING }))).toContain(`<h1>${want.account}</h1>`);
  });
  it('says whose server the browser trusts, and about the phone apps', () => {
    const whose = profile === 'ky' ? 'this server' : "Krotri's server";
    expect(trustText).toContain(`In a browser, you trust ${whose} to send you the right code each time you open the app.`);
    expect(trustText).toContain('The phone apps are signed');
    expect(trustText.includes('opens a Krotri Account page')).toBe(profile === 'krotri');
  });
  it('offers only its own brand pair and starts on it', () => {
    expect(THEME_CHOICES.map(c => c.pair.name)).toEqual(want.pairs);
    expect(storedTheme()).toBe(want.start);
  });
});
