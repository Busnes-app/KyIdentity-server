import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { LegalFooter } from './LegalFooter';

describe('legal footer', () => {
  it('is the operator line, with no links in the Ky build', () => {
    const html = renderToStaticMarkup(<LegalFooter />);
    expect(html).toContain('class="ky-legal-footer"');
    expect(html).toContain('Built on Ky Technologies.');
    expect(html).not.toContain('<a ');
  });
});
