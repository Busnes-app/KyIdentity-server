import React, { useEffect, useRef, useState } from 'react';
import { errorMessage } from '../api';
import { names } from '../brand';
import { exportRecovery, parseRecoveryRequest, type RecoveryRequest, type SignedExport } from '../recoveryExport';
import type { PairedSystem } from '../types';
import { Modal } from './Modal';
import { isCancelled, useStepUp } from './StepUpPrompt';

const people = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'person' : 'people'}`;

/** What is about to be signed, in one phrase. */
function summary(r: RecoveryRequest): string {
  if (r.kind === 'release') return 'The statement for the release: whose updates have not arrived yet';
  return r.parts ? `Who has access: part ${r.part} of ${r.parts}` : 'Who has access';
}

/**
 * Signs one of KyPost's recovery requests for a connection. Everything lives in this
 * component's state, so closing it forgets the request and the signed answer.
 */
export function RecoveryExport({ system, onClose }: { system: PairedSystem; onClose: () => void }) {
  const [text, setText] = useState('');
  const [request, setRequest] = useState<RecoveryRequest | null>(null);
  const [signed, setSigned] = useState<(SignedExport & { until: Date }) | null>(null);
  const [expired, setExpired] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  const { requestGrant, stepUpPrompt } = useStepUp();
  const open = useRef(true);
  useEffect(() => { open.current = true; return () => { open.current = false; }; }, []);
  useEffect(() => {
    if (!signed) return;
    const timer = setTimeout(() => setExpired(true), signed.until.getTime() - Date.now());
    return () => clearTimeout(timer);
  }, [signed]);

  const startOver = () => { setText(''); setRequest(null); setSigned(null); setExpired(false); setCopied(false); setError(''); };
  const review = (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try { setRequest(parseRecoveryRequest(text, system.id)); setText(''); } catch (err) { setError(errorMessage(err)); }
  };
  const sign = async () => {
    if (!request || busy) return;
    setBusy(true);
    setError('');
    const path = `/api/admin/systems/${encodeURIComponent(system.id)}/${request.kind === 'release' ? 'recovery-release' : 'recovery-evidence'}`;
    try {
      const grant = await requestGrant(`Sign for the recovery of '${system.name}'? ${summary(request)}.`, `POST ${path}`);
      const asked = Date.now();
      const answer = await exportRecovery(path, request, grant);
      if (!open.current) return;
      setExpired(false);
      setCopied(false);
      setSigned({ ...answer, until: new Date(asked + answer.validFor) });
    } catch (err) {
      if (open.current && !isCancelled(err)) setError(errorMessage(err, 'Could not sign the request'));
    } finally {
      if (open.current) setBusy(false);
    }
  };
  const copy = async () => {
    if (!signed) return;
    try { await navigator.clipboard.writeText(signed.text); setCopied(true); setError(''); } catch { setError('The browser did not copy it. Save it as a file instead.'); }
  };
  const save = () => {
    if (!signed || !request) return;
    const url = URL.createObjectURL(new Blob([signed.text], { type: 'application/json' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = request.kind === 'release' ? 'recovery-release.json' : `recovery-part-${request.part ?? 1}-of-${request.parts ?? 1}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  const alert = error && <div className="alert-box error" role="alert">{error}</div>;
  return <>
    <Modal title={`Sign for a ${names.mail} recovery`} onClose={onClose}>
      {!request ? <form onSubmit={review}>
        <div className="modal-body">
          <p className="modal-desc">A {names.mail} server that was restored from a backup asks {names.account} who has access today. Paste one of its requests. You see what it asks for before anything is signed.</p>
          <div className="form-group">
            <label className="form-label" htmlFor="recovery-request">Request from {names.mail}</label>
            <textarea id="recovery-request" className="form-textarea font-mono" rows={6} required spellCheck={false} autoCapitalize="none" autoComplete="off" autoFocus
              placeholder={'{"version":2,"nonce":"…"}'} value={text} onChange={e => setText(e.target.value)} />
          </div>
          {alert}
        <div className="modal-footer">
          <button type="button" className="secondary-btn" onClick={onClose}>Cancel</button>
          <button type="submit" className="primary-btn" disabled={!text.trim()}>Review</button>
        </div>
        </div>
      </form> : <>
        <div className="modal-body">
          <dl className="connection-details">
            <dt>Connection</dt><dd>{system.name}</dd>
            <dt>Server</dt><dd className="font-mono">{system.callbackUrl}</dd>
            <dt>What is signed</dt><dd>{summary(request)}</dd>
            {request.people !== undefined && <><dt>People</dt><dd>{people(request.people)}{request.parts && request.parts > 1 ? ` in this part, ${people(request.setCount ?? 0)} in all parts` : ''}</dd></>}
            <dt>Recovery run</dt><dd><code>{request.nonce}</code></dd>
          </dl>
          {!signed && <p className="modal-desc mt-3">Sign only if you started this recovery. {names.mail} uses the answer to decide who can sign in there again.</p>}
          {signed && !expired && <div className="alert-box success mt-3" role="status"><div>
            <p>Signed. {names.mail} accepts it until {signed.until.toLocaleTimeString()}.</p>
            {request.kind === 'evidence' && <p>It contains names and email addresses. Delete the file after the recovery.</p>}
          </div></div>}
          {signed && expired && <div className="alert-box mt-3" role="status">This answer has run out. Sign it again.</div>}
          {alert}
        <div className="modal-footer">
          <button type="button" className="secondary-btn" disabled={busy} onClick={startOver}>{signed ? 'Next request' : 'Back'}</button>
          {signed && !expired ? <>
            <button type="button" className="secondary-btn" onClick={() => void copy()}>{copied ? 'Copied' : 'Copy'}</button>
            <button type="button" className="primary-btn" onClick={save}>Save as file</button>
          </> : <button type="button" className="primary-btn" disabled={busy} onClick={() => void sign()}>{busy ? 'Signing…' : signed ? 'Sign again' : 'Sign'}</button>}
        </div>
        </div>
      </>}
    </Modal>
    {stepUpPrompt}
  </>;
}
