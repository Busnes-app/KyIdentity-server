import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ky from '../ky-ui/brand-build.json';
import krotri from '../ky-ui/brand-build-krotri.json';

afterEach(() => {
  vi.doUnmock('../ky-ui/brand-build.json');
  vi.resetModules();
});

describe('legal footer', () => {
  for (const [name, build] of [['Ky', ky], ['Krotri', krotri]] as const) {
    it(`renders the ${name} build's footer from its brand profile`, async () => {
      vi.resetModules();
      vi.doMock('../ky-ui/brand-build.json', () => ({ default: build }));
      const { LegalFooter } = await import('./LegalFooter');
      const html = renderToStaticMarkup(<LegalFooter />);
      expect(html).toMatch(/^<footer class="ky-legal-footer">/);
      expect(html).toContain(`<p class="ky-legal-line">${build.strings.operatorLine}</p>`);
      if (name === 'Krotri') {
        expect(krotri.strings.operatorLine).toBe('Krotri, built on Ky\u00a0Technologies.');
        expect(html).toContain(`<a href="${krotri.legal.eula}" target="_blank" rel="noopener noreferrer">EULA</a>`);
        expect(html).toContain(`<a href="${krotri.legal.privacy}" target="_blank" rel="noopener noreferrer">Privacy Policy</a>`);
        // Links, then the line, then the notice boxed last: on every page, not only key pages.
        expect(html).toMatch(/^<footer class="ky-legal-footer"><div class="ky-legal-links">.*<\/div><p class="ky-legal-line">[^<]*<\/p><p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Krotri&#x27;s server for this page\.<\/p><\/footer>$/);
        expect(html).not.toMatch(/Status|Support/);
      } else {
        expect(html).toBe('<footer class="ky-legal-footer"><p class="ky-legal-line">Built on Ky Technologies.</p></footer>');
      }
    });
  }
});
