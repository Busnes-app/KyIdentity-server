import type React from 'react';
import build from '../ky-ui/brand-build.json';

const brand: Pick<typeof build, 'strings'> & { legal?: { eula: string; privacy: string } } = build;

/** `children`: a notice boxed under the operator line, such as the code-not-verified notice. */
export function LegalFooter({ children }: { children?: React.ReactNode }) {
  return (
    <footer className="ky-legal-footer">
      {brand.legal && <div className="ky-legal-links">
        <a href={brand.legal.eula} target="_blank" rel="noopener noreferrer">EULA</a>
        <span aria-hidden="true">·</span>
        <a href={brand.legal.privacy} target="_blank" rel="noopener noreferrer">Privacy Policy</a>
      </div>}
      <p className="ky-legal-line">{brand.strings.operatorLine}</p>
      {children}
    </footer>
  );
}
