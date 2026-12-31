import { ApiError, isRecord } from './api';
import { importKeyringSecret, parseRecoveryKey, unwrapRoot, wrapRoot } from './keyringCrypto';
import type { RingContext } from './keyringCrypto';
import { parseBeginLogin, parseBeginRegistration } from './parsers';
import type { FinishAssertion, FinishRegistration } from './webauthn';

// Guided steps carry their own CSRF token, bound to the setup cookie; every answer brings
// the next one, since each step rotates the cookie.
let csrf = '';
// When the setup has to be finished, on this browser's own clock; 0 while unknown.
let ends = 0;

async function send(path: string, body?: object): Promise<unknown> {
  const res = await fetch('/api/onboarding/' + path, {
    method: body ? 'POST' : 'GET',
    credentials: 'same-origin',
    headers: body ? { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  let data: unknown = {};
  try { data = JSON.parse(await res.text()); } catch { /* not JSON */ }
  if (isRecord(data) && typeof data.csrfToken === 'string') csrf = data.csrfToken;
  if (!res.ok) throw new ApiError(res.status, data);
  if (isRecord(data) && isRecord(data.steps) && typeof data.steps.deadline === 'number') {
    const now = Date.now();
    // The answer's Date header is the server's clock, so a wrong clock here doesn't matter.
    ends = data.steps.deadline * 1000 + now - (Date.parse(res.headers.get('Date') ?? '') || now);
  }
  return data;
}

/** Whether the time to finish the setup is over; undefined when this tab never learned it. */
export const setupOver = () => ends ? Date.now() >= ends : undefined;

/** Calls done once that time is over, for a page that stays open; returns how to stop. Looks at the
 *  clock again and again, since one long timer runs late after the computer has slept. */
export function onSetupOver(done: () => void) {
  const timer = setInterval(() => {
    if (!setupOver()) return;
    clearInterval(timer);
    done();
  }, 5_000);
  return () => clearInterval(timer);
}

/** Where to sign up again, if this server names a page. */
export async function signupURL(): Promise<string | undefined> {
  try {
    const v = await send('brand');
    return isRecord(v) && typeof v.signup === 'string' && v.signup.startsWith('https://') ? v.signup : undefined;
  } catch {
    return undefined;
  }
}

export type Setup = {
  address: string;
  recovery: boolean;
  factor: boolean;
  sms: boolean;
  voice?: boolean;
  countries: string[];
  ring: Omit<RingContext, 'keyring_version'>;
};

/** The holder came back by signing in and must first prove the factor already set up. */
export type ConfirmFactor = { confirm: 'passkey' | 'kyauth' };

function str(o: Record<string, unknown>, key: string) {
  if (typeof o[key] !== 'string' || !o[key]) throw new Error('The setup response could not be read.');
  return o[key];
}

export function parseSetup(value: unknown): Setup | ConfirmFactor {
  if (isRecord(value) && value.state === 'confirm_factor' && (value.factor === 'passkey' || value.factor === 'kyauth')) return { confirm: value.factor };
  if (!isRecord(value) || value.state !== 'setting_up' || !isRecord(value.steps)) throw new Error('The setup response could not be read.');
  const s = value.steps;
  return {
    address: str(s, 'address'), recovery: s.recovery === true, factor: s.factor === true, sms: value.sms === true, voice: value.voice === true,
    countries: Array.isArray(value.countries) ? value.countries.filter((c): c is string => typeof c === 'string') : [],
    ring: { issuer: str(value, 'issuer'), org_id: str(s, 'org_id'), user_id: str(s, 'user_id') },
  };
}

export async function checkGuidedSetup(): Promise<Setup | ConfirmFactor | 'expired' | 'unavailable'> {
  try {
    return parseSetup(await send('status'));
  } catch (err) {
    return err instanceof ApiError && err.status === 401 && err.code === 'invalid_setup' ? 'expired' : 'unavailable';
  }
}

/** One step; true once it completed onboarding. */
async function step(path: string, body: object) {
  const v = await send(path, body);
  return isRecord(v) && v.completed === true;
}

const MAIL_RESULTS = ['delivered', 'undelivered', 'sent_again', 'waiting', 'unknown'] as const;

export const guided = {
  /** Resolves to whether this number may be called instead. */
  sendCode: async (kind: 'email' | 'sms', contact: string, delivery: 'sms' | 'call' = 'sms') => {
    const v = await send('recovery/start', { kind, contact, delivery });
    return isRecord(v) && v.call === true;
  },
  /** What became of the mail with the code: '' while there is nothing to say, 'sent_again' after a
   *  second try, 'waiting' while it isn't sent yet, 'unknown' if nobody can tell whether it was. */
  mailResult: async () => {
    const v = await send('recovery/mail');
    return (isRecord(v) && MAIL_RESULTS.find((r) => r === v.result)) || '';
  },
  verifyCode: (code: string) => step('recovery/verify', { code }),
  passkeyBegin: async () => parseBeginRegistration(await send('passkey/begin', {})),
  passkeyFinish: (r: FinishRegistration) => step('passkey/finish', r),
  assertBegin: async () => parseBeginLogin(await send('passkey/assert/begin', {})),
  // The server binds the assertion to the setup holder, so the handle is not sent.
  assertFinish: ({ userHandle: _, ...a }: FinishAssertion) => step('passkey/assert/finish', a),
  kyauthPair: async () => {
    const v = await send('kyauth/pair', {});
    if (!isRecord(v) || typeof v.qrPayload !== 'string' || typeof v.pinCode !== 'string') throw new Error('The pairing response could not be read.');
    return { qr: v.qrPayload, pin: v.pinCode };
  },
  kyauthChallenge: async () => {
    const v = await send('kyauth/challenge', {});
    if (!isRecord(v) || typeof v.challengeId !== 'string' || typeof v.matchDigits !== 'string') throw new Error('The approval request could not be read.');
    return { id: v.challengeId, digits: v.matchDigits };
  },
  kyauthFinish: (challengeId: string) => step('kyauth/finish', { challengeId }),
  keyring: (body: object) => step('keyring', body),
};

/** Calls refused if the mail with the code is, while a page waits for that code; returns how to
 *  stop. Asks every 10 seconds, for 15 minutes at most. unsent hears 'waiting' while the mail isn't
 *  sent yet, '' once it is no longer waiting, and 'unknown', which is final. */
export function onMailRefused(refused: (sentAgain: boolean) => void, unsent: (state: '' | 'waiting' | 'unknown') => void = () => {}) {
  let left = 90;
  let over = false;
  const stop = () => { over = true; clearInterval(timer); };
  const timer = setInterval(() => {
    if (left-- === 0) { stop(); return; }
    guided.mailResult().then((result) => {
      if (over) return;
      if (result === '' || result === 'waiting') { unsent(result); return; }
      stop();
      if (result === 'unknown') { unsent(result); return; }
      if (result !== 'delivered') refused(result === 'sent_again');
    }, () => { /* the next one may work */ });
  }, 10_000);
  return stop;
}

/**
 * The Emergency Kit check: seals the keyring root under the kit's key, then reopens the
 * wrapper with the key the holder typed back. Nothing is stored unless that works.
 */
export async function sealCheckedRecovery(context: RingContext, kit: string, typed: string, root: Uint8Array<ArrayBuffer>) {
  const id = crypto.randomUUID();
  const binding = { context, id, kind: 'recovery' } as const;
  const key = parseRecoveryKey(kit);
  const sealed = await wrapRoot(binding, await importKeyringSecret(key).finally(() => key.fill(0)), root);
  const back = parseRecoveryKey(typed);
  let opened: Uint8Array;
  try {
    opened = await unwrapRoot(binding, await importKeyringSecret(back).finally(() => back.fill(0)), sealed);
  } catch {
    throw new Error('That key does not match your Emergency Kit.');
  }
  if (opened.length !== root.length || opened.some((b, i) => b !== root[i])) throw new Error('That key does not match your Emergency Kit.');
  opened.fill(0);
  return { id, kind: 'recovery', sealed };
}
