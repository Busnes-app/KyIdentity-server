import { announceSession, ApiError, errorMessage, fetchCSRF, isRecord } from './api';
import { cancelStepUp } from './stepUp';

// KyPost's requests for signed recovery evidence, checked as the server checks them
// (internal/api/recovery_evidence.go), so a wrong one is refused before the second factor.

export interface RecoveryRequest {
  kind: 'evidence' | 'release';
  nonce: string;
  /** Of people this request names; absent on a release statement. */
  people?: number;
  part?: number;
  parts?: number;
  /** Of people in all parts together. */
  setCount?: number;
  /** The pasted text, unchanged: what was shown is what is sent. */
  body: string;
  /** What the answer must say it is. */
  eventType: string;
  eventId: string;
}

const nonce = /^[0-9a-f]{64}$/;
const subject = /^[A-Za-z0-9_-]{1,128}$/;
const within = (value: unknown, low: number, high: number): value is number => Number.isInteger(value) && Number(value) >= low && Number(value) <= high;
const maxBytes = 256 << 10;

/** Reads what KyPost asks for, or throws with the reason in plain words. failing: the connection doesn't work now. */
export function parseRecoveryRequest(text: string, systemId: string, failing = false): RecoveryRequest {
  const body = text.trim();
  let q: unknown;
  try { q = JSON.parse(body); } catch { throw new Error('This is not a complete request. Copy the whole JSON object.'); }
  if (!isRecord(q)) throw new Error('This is not one request. Copy a single JSON object.');
  if (typeof q.systemId === 'string' && q.systemId !== systemId) throw new Error('This request names another connection.');
  if (isRecord(q.run) || Array.isArray(q.requests)) throw new Error('This is the whole answer to the challenge. Copy one entry of run.requests, one at a time.');
  if (isRecord(q.challenge) || 'epoch' in q) throw new Error('This is the whole challenge. Send only its nonce and its subjects: {"nonce":"…","subjects":["…"]}');
  if (typeof q.nonce !== 'string' || !nonce.test(q.nonce)) throw new Error('This is not a recovery request: the number of the run is missing or damaged.');
  const fields = Object.keys(q).sort().join(' ');
  if (fields === 'nonce version') {
    if (q.version !== 2) throw new Error('This version of the request is not supported. A release needs "version":2.');
    if (new TextEncoder().encode(body).length > 1 << 10) throw new Error('This request is too long. It holds only the version and the nonce.');
    return { kind: 'release', nonce: q.nonce, body, eventType: 'recovery.release', eventId: `${q.nonce}.release` };
  }
  const subjects = q.subjects;
  if (!Array.isArray(subjects) || !subjects.every(id => typeof id === 'string' && subject.test(id)) || new Set(subjects).size !== subjects.length) {
    throw new Error('This is not a recovery request: the list of people is missing or damaged.');
  }
  const size = new TextEncoder().encode(body).length;
  if (fields === 'nonce subjects') {
    if (!within(subjects.length, 1, 256) || size > 64 << 10) throw new Error('A request without parts names 1 to 256 people.');
    if (failing) throw new Error('This connection is failing. A request without parts can be signed only while the connection works; a run in parts can be signed anyway.');
    return { kind: 'evidence', nonce: q.nonce, people: subjects.length, body, eventType: 'recovery.evidence', eventId: q.nonce };
  }
  const { part, parts, setCount } = q;
  if (fields !== 'nonce part parts setCount setSha256 subjects version' || q.version !== 2 || !within(parts, 1, 10) || !within(part, 1, parts) ||
    typeof q.setSha256 !== 'string' || !nonce.test(q.setSha256) || !within(subjects.length, 1, 1000) || size > maxBytes ||
    subjects.some((id, i) => i > 0 && subjects[i - 1] >= id) || !within(setCount, subjects.length + parts - 1, subjects.length + (parts - 1) * 1000)) {
    throw new Error('This part is damaged or incomplete. Copy it again from the recovery.');
  }
  return { kind: 'evidence', nonce: q.nonce, people: subjects.length, part, parts, setCount, body, eventType: 'recovery.evidence.part', eventId: `${q.nonce}.${part}` };
}

export interface SignedExport {
  /** What KyPost takes: the exact bytes in base64 and the four signature headers. */
  text: string;
  /** Milliseconds KyPost accepts it for, from its signature on. */
  validFor: number;
}

function base64(bytes: Uint8Array): string {
  const chunks: string[] = [];
  for (let i = 0; i < bytes.length; i += 0x8000) chunks.push(String.fromCharCode(...bytes.subarray(i, i + 0x8000)));
  return btoa(chunks.join(''));
}

const lost = 'The answer came without its signature, so it can\'t be used. Usually a proxy in front of this server removes the signature headers. Let them pass, then sign again.';

/** Says in a true sentence what a refusal means for whoever signs. */
export function exportError(err: unknown): string {
  if (!(err instanceof ApiError)) return errorMessage(err, 'Could not sign the request');
  if (err.code === 'step_up_required') return 'The confirmation has run out or was used already. Nothing was signed. Sign again.';
  if (err.status === 404) return 'Nothing was signed: this connection is gone, or it no longer belongs to the mail app. Close this and look at the list again.';
  if (err.status >= 500) return 'Nothing was signed because of a fault on this server. Its log names the cause. Try again when it is solved.';
  return err.message;
}

/**
 * Spends the grant on one export and returns it as KyPost takes it. A grant that is no longer
 * wanted, or that never reached the export, is given back.
 */
export async function exportRecovery(path: string, request: RecoveryRequest, stepUpToken: string, signal: AbortSignal): Promise<SignedExport> {
  let csrf: string;
  try {
    csrf = await fetchCSRF(true); // fresh: the request spends the grant, so there is no second try
    signal.throwIfAborted();
  } catch (err) {
    await cancelStepUp(stepUpToken).catch(() => {});
    throw err;
  }
  const res = await fetch(path, {
    method: 'POST', credentials: 'same-origin', cache: 'no-store', body: request.body, signal,
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf, 'X-KyIdentity-StepUp': stepUpToken },
  });
  const bytes = new Uint8Array(await res.arrayBuffer());
  let answer: unknown;
  try { answer = JSON.parse(new TextDecoder().decode(bytes)); } catch { answer = null; }
  announceSession(res.status, answer);
  if (!res.ok) throw new ApiError(res.status, answer);
  const header = (name: string) => res.headers.get(`X-KySignOn-${name}`) ?? '';
  const signed = { bodyBase64: base64(bytes), signature: header('Signature'), timestamp: header('Timestamp'), eventType: header('Event-Type'), eventId: header('Event-ID') };
  if (!signed.signature || !signed.timestamp || !signed.eventType || !signed.eventId) throw new Error(lost);
  const issued = isRecord(answer) ? Date.parse(String(answer.issuedAt)) : NaN;
  // Only evidence states its end; KyPost takes a release statement for five minutes.
  const expires = isRecord(answer) && request.kind === 'evidence' ? Date.parse(String(answer.expiresAt)) : issued + 5 * 60_000;
  if (signed.eventType !== request.eventType || signed.eventId !== request.eventId || !(expires > issued)) {
    throw new Error('The answer belongs to another request, so it is not shown.');
  }
  return { text: JSON.stringify(signed), validFor: expires - issued };
}
