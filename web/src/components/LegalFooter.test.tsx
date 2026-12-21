import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ky from '../ky-ui/brand-build.json';
import krotri from '../ky-ui/brand-build-krotri.json';

afterEach(() => {
  vi.doUnmock('../ky-ui/brand-build.json');
  vi.resetModules();
});

const load = async (build: typeof ky | typeof krotri) => {
  vi.resetModules();
  vi.doMock('../ky-ui/brand-build.json', () => ({ default: build }));
  return (await import('./LegalFooter')).LegalFooter;
};

describe('legal footer', () => {
  it('is EULA · Privacy Policy, the line and the notice on every Krotri page', async () => {
    const LegalFooter = await load(krotri);
    expect(krotri.strings.operatorLine).toBe('Krotri, built on Ky\u00a0Technologies.');
    for (const html of [renderToStaticMarkup(<LegalFooter />), renderToStaticMarkup(<LegalFooter notice />)]) {
      expect(html).toBe('<footer class="ky-legal-footer"><div class="ky-legal-links">'
        + `<a href="${krotri.legal.eula}" target="_blank" rel="noopener noreferrer">EULA</a><span aria-hidden="true">·</span>`
        + `<a href="${krotri.legal.privacy}" target="_blank" rel="noopener noreferrer">Privacy Policy</a></div>`
        + `<p class="ky-legal-line">${krotri.strings.operatorLine}</p>`
        + '<p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Krotri&#x27;s server for this page.</p></footer>');
    }
  });

  it('is the line only in the Ky build, with the notice on key pages', async () => {
    const LegalFooter = await load(ky);
    expect(renderToStaticMarkup(<LegalFooter />)).toBe('<footer class="ky-legal-footer"><p class="ky-legal-line">Built on Ky Technologies.</p></footer>');
    expect(renderToStaticMarkup(<LegalFooter notice />)).toBe('<footer class="ky-legal-footer"><p class="ky-legal-line">Built on Ky Technologies.</p>'
      + '<p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Ky&#x27;s server for this page.</p></footer>');
  });
});
