import React, { useEffect, useRef, useState } from 'react';
import { errorMessage } from '../api';
import { names } from '../brand';
import { exportError, exportRecovery, parseRecoveryRequest, type RecoveryRequest, type SignedExport } from '../recoveryExport';
import { resyncApp } from '../resend';
import { cancelStepUp } from '../stepUp';
import type { PairedSystem } from '../types';
import { Modal } from './Modal';
import { isCancelled, useStepUp } from './StepUpPrompt';

const people = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'person' : 'people'}`;

/** What is about to be signed, in one phrase. */
function summary(r: RecoveryRequest): string {
  if (r.kind === 'release') return 'The statement for the release: whose updates have not arrived yet';
  return r.parts ? `Who has access: part ${r.part} of ${r.parts}` : 'Who has access';
}

const fileName = (r: RecoveryRequest) => r.kind === 'release' ? 'recovery-release.json' : r.parts ? `recovery-part-${r.part}-of-${r.parts}.json` : 'recovery-evidence.json';

/**
 * Signs one of KyPost's recovery requests for a connection. The request and the signed answer
 * live in this component's state only: closing it, going on or the end of the answer's validity
 * forgets them.
 */
export function RecoveryExport({ system, onClose }: { system: PairedSystem; onClose: () => void }) {
  const [text, setText] = useState('');
  const [request, setRequest] = useState<RecoveryRequest | null>(null);
  const [signed, setSigned] = useState<(SignedExport & { until: Date }) | null>(null);
  const [expired, setExpired] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState(false);
  // By the number of the run: a resync counts only for the run it names.
  const [resyncs, setResyncs] = useState<Record<string, 'sending' | 'queued' | undefined>>({});
  const resync = request ? resyncs[request.nonce] : undefined;
  const { requestGrant, stepUpPrompt } = useStepUp();
  // The attempt that may still change what is shown; null while none runs.
  const attempt = useRef<AbortController | null>(null);
  const step = useRef<HTMLDivElement>(null);
  const base = `/api/admin/systems/${encodeURIComponent(system.id)}`;

  useEffect(() => () => { attempt.current?.abort(); attempt.current = null; }, []);
  useEffect(() => { if (request) step.current?.focus(); }, [request, signed, expired]);
  useEffect(() => {
    if (!signed) return;
    const timer = setTimeout(() => { setSigned(null); setCopied(false); setExpired(true); }, signed.until.getTime() - Date.now());
    return () => clearTimeout(timer);
  }, [signed]);

  const startOver = () => { setText(''); setRequest(null); setSigned(null); setExpired(false); setCopied(false); setError(''); };
  const review = (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try { setRequest(parseRecoveryRequest(text, system.id, system.status === 'failing')); setText(''); } catch (err) { setError(errorMessage(err)); }
  };
  const sign = async () => {
    if (!request || attempt.current) return;
    const mine = new AbortController();
    attempt.current = mine;
    const current = () => attempt.current === mine;
    setBusy(true);
    setError('');
    setSigned(null);
    const path = `${base}/${request.kind === 'release' ? 'recovery-release' : 'recovery-evidence'}`;
    try {
      const grant = await requestGrant(`Sign for the recovery of '${system.name}'${system.callbackUrl && ` at ${system.callbackUrl}`}? ${summary(request)}.`, `POST ${path}`);
      if (!current()) {
        await cancelStepUp(grant).catch(() => {});
        return;
      }
      const asked = Date.now();
      const answer = await exportRecovery(path, request, grant, mine.signal);
      if (!current()) return;
      setExpired(false);
      setCopied(false);
      setSigned({ ...answer, until: new Date(asked + answer.validFor) });
    } catch (err) {
      if (current() && !isCancelled(err)) setError(exportError(err));
    } finally {
      if (current()) {
        attempt.current = null;
        setBusy(false);
      }
    }
  };
  const startResync = async () => {
    if (!request || resync) return;
    const { nonce } = request;
    const mark = (state?: 'sending' | 'queued') => setResyncs(all => ({ ...all, [nonce]: state }));
    mark('sending');
    setError('');
    try {
      await resyncApp(system, requestGrant, nonce);
      mark('queued');
    } catch (err) {
      mark();
      if (!isCancelled(err)) setError(errorMessage(err, 'Could not start the resync'));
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
    link.download = fileName(request);
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000); // a large file may still be being written
  };

  const alert = error && <div className="alert-box error mt-3" role="alert">{error}</div>;
  return <>
    <Modal title={`Sign for a ${names.mail} recovery`} onClose={onClose}>
      {!request ? <form onSubmit={review}>
        <div className="modal-body">
          <p className="modal-desc">A {names.mail} server that was restored from a backup asks {names.account} who has access today. Paste one of its requests. You see what it asks for before anything is signed.</p>
          <p className="modal-desc">Connection ID of <span className="font-mono">{system.callbackUrl || system.name}</span>, for the first step at {names.mail}: <code>{system.id}</code></p>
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
      </form> : <div className="modal-body" ref={step} tabIndex={-1}>
        <dl className="connection-details">
          <dt>Connection</dt><dd>{system.name}</dd>
          <dt>Connection ID</dt><dd><code>{system.id}</code></dd>
          <dt>Server</dt><dd className="font-mono">{system.callbackUrl || system.name}</dd>
          <dt>What is signed</dt><dd>{summary(request)}</dd>
          {request.people !== undefined && <><dt>People</dt><dd>{people(request.people)}{request.parts && request.parts > 1 ? ` in this part, ${people(request.setCount ?? 0)} in all parts` : ''}</dd></>}
          <dt>Recovery run</dt><dd><code>{request.nonce}</code></dd>
        </dl>
        {!signed && !expired && <div className="alert-box warn mt-3"><div>
          <p>The request doesn't say which connection it belongs to. Compare server and connection ID with the server you are restoring.</p>
          <p>Sign only if you started this recovery. {names.mail} uses the answer to decide who can sign in there again.</p>
        </div></div>}
        {request.parts && !signed && <p className="modal-desc mt-3">{resync === 'queued'
          ? 'The resync of this run has started. It is needed only once.'
          : <>Each run needs one resync, before its first part. "Resync directory" in the menu doesn't count for a recovery. <button type="button" className="secondary-btn sm" disabled={resync === 'sending'} onClick={() => void startResync()}>{resync ? 'Starting…' : 'Start the resync of this run'}</button></>}</p>}
        {signed && <div className="alert-box success mt-3" role="status"><div>
          <p>Signed. {names.mail} accepts it until {signed.until.toLocaleTimeString()}.</p>
          {request.kind === 'evidence' && <p>It contains names and email addresses. {copied ? 'It is in your clipboard now: copy something else when you have used it, and delete' : 'Delete'} any file of it after the recovery.</p>}
        </div></div>}
        {expired && <div className="alert-box warn mt-3" role="status">This answer has run out and was removed. Sign it again.</div>}
        {alert}
        <div className="modal-footer">
          <button type="button" className="secondary-btn" disabled={busy} onClick={startOver}>{signed || expired ? 'Next request' : 'Back'}</button>
          {signed ? <>
            <button type="button" className="secondary-btn" onClick={() => void copy()}>{copied ? 'Copied' : 'Copy'}</button>
            <button type="button" className="primary-btn" onClick={save}>Save as file</button>
          </> : <button type="button" className="primary-btn" disabled={busy} onClick={() => void sign()}>{busy ? 'Signing…' : expired ? 'Sign again' : 'Sign'}</button>}
        </div>
      </div>}
    </Modal>
    {stepUpPrompt}
  </>;
}
