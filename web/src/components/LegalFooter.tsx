import { createContext, useContext, useEffect } from 'react';
import build from '../ky-ui/brand-build.json';

// The legal footer, from the build's vendored ky-ui brand profile (brand-build-krotri.json when
// vite.config.ts selects Krotri): the EULA · Privacy Policy links, the operator line, then the
// "Code not verified" notice boxed under it (.ky-code-notice in index.css). The hosted (Krotri)
// build shows the notice on every page, as KyCalendar, KyMessages and KyPost do; the self-hosted
// (Ky) build has no links and shows the notice only on pages that handle keys (`notice`).
const brand: Pick<typeof build, 'strings' | 'suite'> & { legal?: { eula: string; privacy: string } } = build;

export const NOTICE = `Code not verified: you're trusting ${brand.suite}'s server for this page.`;

/** Set by the app shell: an in-app key page turns the notice on in the self-hosted build. */
export const CodeNoticeContext = createContext<(on: boolean) => void>(() => {});

/** Shows the notice under the app shell's legal footer while the calling page is mounted. */
export function useCodeNotice() {
  const show = useContext(CodeNoticeContext);
  useEffect(() => { show(true); return () => show(false); }, [show]);
}

export function LegalFooter({ notice = false }: { notice?: boolean }) {
  return (
    <footer className="ky-legal-footer">
      {brand.legal && <div className="ky-legal-links">
        <a href={brand.legal.eula} target="_blank" rel="noopener noreferrer">EULA</a>
        <span aria-hidden="true">·</span>
        <a href={brand.legal.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      </div>}
      <p className="ky-legal-line">{brand.strings.operatorLine}</p>
      {(brand.legal || notice) && <p className="ky-code-notice" role="note">{NOTICE}</p>}
    </footer>
  );
}
