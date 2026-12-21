import build from '../ky-ui/brand-build.json';

// The legal footer every Krotri surface shows, from the build's vendored ky-ui brand profile
// (brand-build-krotri.json when vite.config.ts selects Krotri): the EULA · Privacy Policy links,
// the operator line, then, in the hosted (Krotri) build, the "Code not verified" notice boxed under
// it (.ky-code-notice in index.css), on every page. The same logic as KyCalendar, KyMessages and
// KyPost. The self-hosted (Ky) build has no links and no notice.
const brand: Pick<typeof build, 'strings' | 'suite'> & { legal?: { eula: string; privacy: string } } = build;

export function LegalFooter() {
  return (
    <footer className="ky-legal-footer">
      {brand.legal && <div className="ky-legal-links">
        <a href={brand.legal.eula} target="_blank" rel="noopener noreferrer">EULA</a>
        <span aria-hidden="true">·</span>
        <a href={brand.legal.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      </div>}
      <p className="ky-legal-line">{brand.strings.operatorLine}</p>
      {brand.legal && <p className="ky-code-notice" role="note">{`Code not verified: you're trusting ${brand.suite}'s server for this page.`}</p>}
    </footer>
  );
}
