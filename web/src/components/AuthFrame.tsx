import React, { createContext, useContext } from 'react';
import { ThemeSwitcher } from './ThemeSwitcher';
import { useBranding, type Branding } from '../branding';
import { names } from '../brand';
import { LegalFooter } from './LegalFooter';

/** The sign-in heading: the organisation's logo and name when set (issue #145), else KyIdentity's. */
export const AuthBrand: React.FC<{ branding: Branding }> = ({ branding }) => (
  <div className="ky-auth-brand">
    {branding.logoUrl
      ? <img className="brand-logo" src={branding.logoUrl} width={56} height={56} alt="" />
      : <img className="ky-mark-stamp" src="/app-icon.png" width={56} height={56} alt="" />}
    <h1>{branding.name || names.account}</h1>
    <p>{branding.name ? `Sign in with ${names.account}, then open everything.` : 'Sign in once, then open everything.'}</p>
  </div>
);

/** A fixed heading in place of the organisation's: the hosted guided signup shows Krotri. */
export type AuthHeading = { wordmark: string; tagline: string };
export const AuthHeadingContext = createContext<AuthHeading | null>(null);

/** The suite sign-in frame (ky-ui shell): every screen before the dashboard renders inside it,
 * with the legal footer (links, operator line and, in the hosted build, the code notice) last. */
export const AuthFrame: React.FC<{ children: React.ReactNode; after?: React.ReactNode }> = ({ children, after }) => {
  const heading = useContext(AuthHeadingContext);
  const branding = useBranding();
  return (
    <main className="ky-auth">
      <div className="ky-auth-theme"><ThemeSwitcher /></div>
      <div className="ky-auth-body">
        {heading
          ? <div className="ky-auth-brand"><h1>{heading.wordmark}</h1><p>{heading.tagline}</p></div>
          : <AuthBrand branding={branding} />}
        <div className="ky-auth-card">{children}</div>
      </div>
      <LegalFooter />
      {after}
    </main>
  );
};
