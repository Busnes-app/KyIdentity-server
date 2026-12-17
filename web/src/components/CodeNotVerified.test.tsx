import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { CodeNotVerified } from './CodeNotVerified';
import { LegalFooter } from './LegalFooter';

describe('code-not-verified notice', () => {
  it('sits boxed under the legal footer operator line', () => {
    const html = renderToStaticMarkup(<LegalFooter><CodeNotVerified /></LegalFooter>);
    expect(html).toMatch(/<p class="ky-legal-line">[^<]*<\/p><p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Ky&#x27;s server for this page\.<\/p><\/footer>$/);
  });
});
