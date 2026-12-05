import { renderToStaticMarkup } from 'react-dom/server';
import { createElement } from 'react';
import { describe, expect, it } from 'vitest';
import { brandLine, names, profile } from './brand';
import { THEME_CHOICES, storedTheme } from './theme';
import { AuthBrand } from './components/AuthFrame';
import { NO_BRANDING } from './branding';

// Each flavour as ky-launch#11 tables it. `npm test` runs this file under both profiles.
const NBSP = ' ';
const FLAVOURS = {
  ky: { account: 'KyIdentity', auth: 'KyAuth', line: 'Built on Ky Technologies.', pairs: ['Busnes', 'Matter', 'Keystone', 'Forest', 'Damson', 'Nord'], start: 'system' },
  krotri: {
    account: 'Krotri Account', auth: 'Krotri Auth', line: `Krotri is operated by busnes.app${NBSP}LLC. Built on Ky${NBSP}Technologies.`,
    pairs: ['Heather', 'Matter', 'Keystone', 'Forest', 'Damson', 'Nord'], start: 'heather-pair',
  },
};

describe(`the ${profile} build`, () => {
  const want = FLAVOURS[profile];
  it('names its products and operator from its own profile', () => {
    expect([names.account, names.auth, brandLine]).toEqual([want.account, want.auth, want.line]);
    expect(renderToStaticMarkup(createElement(AuthBrand, { branding: NO_BRANDING }))).toContain(`<h1>${want.account}</h1>`);
  });
  it('offers only its own brand pair and starts on it', () => {
    expect(THEME_CHOICES.map(c => c.pair.name)).toEqual(want.pairs);
    expect(storedTheme()).toBe(want.start);
  });
});
