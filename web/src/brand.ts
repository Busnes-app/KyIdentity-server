// Display names and the brand line, from ky-ui's brand.json (brand-krotri.json when
// vite.config.ts selects Krotri). Product IDs, headers and storage keys never change.
import brand from './ky-ui/brand.json';

/** The build's profile: 'krotri' only when vite.config.ts selected it from KY_BRAND. */
export const profile = __KY_BRAND__;
export const suite = brand.suite;

const p = brand.products;
export const names = {
  account: p.kyidentity.name,
  auth: p.kyauth.name,
  mail: p.kypost.name,
  notes: p.kynotes.name,
  drive: p.kydrive.name,
  calendar: p.kycalendar.name,
  chat: p.kymessage.name,
  vault: p.kyvault.name,
};

/** The About and sign-in line: Krotri names its operator, Ky says "Built on Ky Technologies." */
export const brandLine = brand.strings.operatorLine;

/** What a browser user trusts, shown as help text in the keyring settings. The sign-in line is
 * empty in Ky. */
export const trustText = [brand.strings.browserTrustLine, brand.strings.phoneAppsLine, brand.strings.phoneSignInLine]
  .filter(Boolean).join(' ');
