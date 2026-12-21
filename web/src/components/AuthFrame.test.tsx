import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { AuthFrame, AuthHeadingContext } from './AuthFrame';
import { profile } from '../brand';

// Runs in both builds: `npm test` runs it again with KY_BRAND=krotri, so the Krotri case reads
// the real brand-build-krotri.json through vite.config.ts's alias.
const krotri = profile === 'krotri';
const line = krotri ? 'Krotri, built on Ky\u00a0Technologies.' : 'Built on Ky Technologies.';
const notice = '<p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting Krotri&#x27;s server for this page.</p>';
const links = '<div class="ky-legal-links"><a href="https://krotri.com/eula.html" target="_blank" rel="noopener noreferrer">EULA</a><span aria-hidden="true">·</span><a href="https://krotri.com/privacy.html" target="_blank" rel="noopener noreferrer">Privacy Policy</a></div>';
const footer = krotri
  ? `<footer class="ky-legal-footer">${links}<p class="ky-legal-line">${line}</p>${notice}</footer>`
  : `<footer class="ky-legal-footer"><p class="ky-legal-line">${line}</p></footer>`;

describe(`auth frame (${profile} build)`, () => {
  it('ends every signed-out page with the legal footer, after the card', () => {
    const html = renderToStaticMarkup(<AuthFrame><p>card</p></AuthFrame>);
    expect(html).toContain('<main class="ky-auth">');
    expect(html).toContain(`</div></div>${footer}</main>`);
    expect(html.split(line)).toHaveLength(2);
    expect(html.includes('Code not verified')).toBe(krotri);
  });

  it('keeps the footer before the after slot (the step-up prompt)', () => {
    const html = renderToStaticMarkup(<AuthFrame after={<aside>prompt</aside>}><p>card</p></AuthFrame>);
    expect(html).toContain(`${footer}<aside>prompt</aside></main>`);
  });

  it('shows the notice on a key page in either build, once', () => {
    const html = renderToStaticMarkup(<AuthFrame notice><p>card</p></AuthFrame>);
    const suite = krotri ? 'Krotri' : 'Ky';
    expect(html).toContain(`<p class="ky-legal-line">${line}</p><p class="ky-code-notice" role="note">Code not verified: you&#x27;re trusting ${suite}&#x27;s server for this page.</p></footer></main>`);
    expect(html.split('Code not verified')).toHaveLength(2);
  });

  it('shows the operator line once under the guided onboarding heading', () => {
    const html = renderToStaticMarkup(
      <AuthHeadingContext.Provider value={{ wordmark: 'Krotri', tagline: 'Set up your account.' }}>
        <AuthFrame><p>card</p></AuthFrame>
      </AuthHeadingContext.Provider>,
    );
    expect(html).not.toContain('ky-auth-footer');
    expect(html.split(line)).toHaveLength(2);
    expect(html).toContain(`${footer}</main>`);
  });
});
