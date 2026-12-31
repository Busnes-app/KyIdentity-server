import { useEffect, useState } from 'react';
import type { MouseEvent } from 'react';
import { ApiError, apiJson, isRecord } from '../api';
import { legal } from './LegalFooter';

type Versions = { eula_version: string; privacy_version: string };
type Document = 'eula' | 'privacy';
const unopened = { eula: false, privacy: false };

function parseNeeded(value: unknown): Versions | null {
  const v = isRecord(value) ? value.agreement : undefined;
  if (v === null) return null;
  if (!isRecord(v) || typeof v.eula_version !== 'string' || typeof v.privacy_version !== 'string') throw new Error('The server sent an unreadable answer.');
  return { eula_version: v.eula_version, privacy_version: v.privacy_version };
}

/**
 * What the owner of a setup link or grant agrees to before the account is made. kind null and the
 * self-hosted build (it has no documents) ask nothing and send no request. Without an answer the
 * page goes on: the server refuses a setup that lacks the agreement, and refused() asks again.
 */
export function useSetupAgreement(kind: 'activation' | 'onboarding_grant' | 'hosted_passkey' | null, token: string) {
  const asks = Boolean(legal && kind && token);
  const [needed, setNeeded] = useState<Versions | null | undefined>(asks ? undefined : null);
  const [opened, setOpened] = useState(unopened);
  const [agreed, setAgreed] = useState(false);
  const [round, setRound] = useState(0);

  useEffect(() => {
    if (!asks) return;
    let live = true;
    const answer = (versions: Versions | null) => { if (live) setNeeded(versions); };
    apiJson('/api/auth/setup/agreement', parseNeeded, { method: 'POST', body: JSON.stringify({ kind, token }) })
      .then(answer, () => answer(null));
    return () => { live = false; };
  }, [asks, kind, token, round]);

  return {
    needed, opened, agreed, setAgreed,
    open: (document: Document) => setOpened(was => ({ ...was, [document]: true })),
    /** The account can't be set up yet. */
    blocked: needed === undefined || (needed !== null && !agreed),
    /** What the setup request carries. */
    body: needed && agreed ? { agreement: needed } : {},
    /** After a failed setup: starts over with the current documents if the server refused for that. */
    refused: (err: unknown) => {
      if (!asks || !(err instanceof ApiError) || err.code !== 'agreement_required') return;
      setNeeded(undefined);
      setOpened(unopened);
      setAgreed(false);
      setRound(n => n + 1);
    },
  };
}

const names: Record<Document, string> = { eula: 'EULA', privacy: 'Privacy Policy' };

/** The box, greyed out until this page's own link to each document was used. */
export function SetupAgreement({ agreement: { needed, opened, open, agreed, setAgreed } }: { agreement: ReturnType<typeof useSetupAgreement> }) {
  if (!legal || !needed) return null;
  const urls = legal;
  const missing = (['eula', 'privacy'] as const).filter(document => !opened[document]);
  // Enter on a link is a click too. A middle click is an auxclick.
  const link = (document: Document) => (
    <a href={urls[document]} target="_blank" rel="noopener noreferrer" onClick={() => open(document)}
      onAuxClick={(e: MouseEvent) => { if (e.button === 1) open(document); }}>{names[document]}</a>
  );
  return (
    <div className="ky-setup-agreement">
      <p className="ky-auth-note">Please read: {link('eula')} and {link('privacy')} (each opens in a new tab).</p>
      <div className="ky-setup-agreement-box">
        <input id="setup-agreement" type="checkbox" checked={agreed} disabled={missing.length > 0} required
          aria-describedby="setup-agreement-hint" onChange={(e) => setAgreed(e.target.checked)} />
        <label htmlFor="setup-agreement">I agree to the EULA, and I have read the Privacy Policy.</label>
      </div>
      <p id="setup-agreement-hint" className="ky-auth-note" role="status">
        {missing.length ? `To tick the box, first open the ${missing.map(document => names[document]).join(' and the ')} above.` : agreed ? '' : 'Tick the box to go on.'}
      </p>
    </div>
  );
}
