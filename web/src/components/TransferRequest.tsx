import { useEffect, useRef, useState } from 'react';
import { errorMessage } from '../api';
import { names } from '../brand';
import { formatSAS } from '../keyringCrypto';
import type { RingContext } from '../keyringCrypto';
import { runRequester } from '../keyringTransfer';

/** The new browser's side while another browser approves: the waiting note, then the number. */
export function TransferRequest({ sas, onCancel }: { sas: string | null; onCancel: () => void }) {
  return (
    <div className="alert-box" role="status" style={{ flexDirection: 'column', alignItems: 'stretch' }}>
      {sas === null ? <>
        <p style={{ margin: 0 }}><strong>Waiting for approval on another browser.</strong> We’ve let your trusted browsers know.</p>
        <p style={{ margin: 0 }}>On your other browser, open {names.account} and sign in. The request appears there.</p>
      </> : <>
        <p style={{ margin: 0 }}>Check that your other browser shows</p>
        <p className="font-mono" style={{ margin: 0, fontSize: '2rem', letterSpacing: '0.1em' }}>{formatSAS(sas)}</p>
        <p style={{ margin: 0 }}>If it matches, approve there. If it doesn’t, deny there.</p>
      </>}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
        <button type="button" className="secondary-btn" onClick={onCancel}>Cancel request</button>
      </div>
    </div>
  );
}

/**
 * Runs one new-browser request; onRoot owns the opened root key. prepare runs once the
 * request is approved and before the claim, and its result goes to onRoot: a step-up
 * there that is cancelled or fails never spends the approval. Unmounting cancels.
 */
export function useTransferRequest<P = undefined>(
  onRoot: (root: Uint8Array<ArrayBuffer>, prepared: P | undefined) => Promise<void>,
  prepare?: () => Promise<P>,
) {
  const [active, setActive] = useState(false);
  const [sas, setSAS] = useState<string | null>(null);
  const [error, setError] = useState('');
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const start = (context: RingContext) => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    const live = () => controller.current === current && !current.signal.aborted;
    setError('');
    setSAS(null);
    setActive(true);
    let prepared: P | undefined;
    void runRequester(context, {
      signal: current.signal,
      onUpdate: update => { if (live()) setSAS(update.kind === 'sas' ? update.sas : null); },
      beforeClaim: async () => { if (prepare) prepared = await prepare(); },
    }).then(root => {
      if (live()) return onRoot(root, prepared);
      root.fill(0);
    }).catch(err => {
      if (live()) setError(errorMessage(err, 'This request ended. Start again from this browser.'));
    }).finally(() => {
      if (controller.current === current) {
        controller.current = null;
        setActive(false);
        setSAS(null);
      }
    });
  };

  const cancel = () => {
    controller.current?.abort();
    controller.current = null;
    setActive(false);
    setSAS(null);
  };

  return { active, sas, error, start, cancel };
}
