import build from '../ky-ui/brand-build.json';

// The legal footer, from the build's vendored ky-ui brand profile (brand-build-krotri.json when
// vite.config.ts selects Krotri): the EULA · Privacy Policy links, then the operator line. The
// self-hosted (Ky) build has no links.
const brand: Pick<typeof build, 'strings' | 'suite'> & { legal?: { eula: string; privacy: string } } = build;

/** The documents of the build's operator; the self-hosted build has none. */
export const legal = brand.legal;

export function LegalFooter() {
  return (
    <footer className="ky-legal-footer">
      {brand.legal && <div className="ky-legal-links">
        <a href={brand.legal.eula} target="_blank" rel="noopener noreferrer">EULA</a>
        <span aria-hidden="true">·</span>
        <a href={brand.legal.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      </div>}
      <p className="ky-legal-line">{brand.strings.operatorLine}</p>
    </footer>
  );
}
