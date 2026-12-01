/**
 * The invisible proof-of-work check (server: internal/auth/pow.go). Before a protected
 * request the page fetches a challenge for the route and account, solves it in a Web Worker
 * so the page never freezes, and sends the answer in the KyIdentity-PoW header. Ported from
 * ky_server_base's CaptchaWidget, without the visible widget.
 */
export const POW_HEADER = 'KyIdentity-PoW';

export interface PoWRequest {
  /** The route's purpose, as the server names it (login, activate, reset, forgot, ...). */
  purpose: string;
  /** The account the route names, when it names one; the challenge is bound to it. */
  account?: string;
  /** Told when solving starts and ends, for a busy state. */
  onSolving?: (solving: boolean) => void;
}

interface Challenge { algorithm: string; purpose: string; salt: string; challenge: string; maxnumber: number; expires_at: number; signature: string }

function parseChallenge(raw: unknown): Challenge {
  const v = (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>;
  if ( v.algorithm !== 'SHA-256' || typeof v.purpose !== 'string' || typeof v.salt !== 'string' ||
    typeof v.challenge !== 'string' || typeof v.maxnumber !== 'number' || typeof v.expires_at !== 'number' ||
    typeof v.signature !== 'string') throw new Error('The server sent an unreadable security check');
  return { algorithm: v.algorithm, purpose: v.purpose, salt: v.salt, challenge: v.challenge, maxnumber: v.maxnumber, expires_at: v.expires_at, signature: v.signature };
}

function solve(c: Challenge): Promise<number> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL('./pow.worker.ts', import.meta.url), { type: 'module' });
    worker.onmessage = (e: MessageEvent<number>) => { worker.terminate(); resolve(e.data); };
    worker.onerror = () => { worker.terminate(); reject(new Error('The security check could not run in this browser')); };
    worker.postMessage({ salt: c.salt, challenge: c.challenge, maxnumber: c.maxnumber });
  });
}

function base64url(text: string): string {
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** A solved proof for the header, or null when the server has the check turned off. */
export async function solvePoW(req: PoWRequest): Promise<string | null> {
  const q = new URLSearchParams({ purpose: req.purpose });
  if (req.account) q.set('account', req.account);
  const res = await fetch('/api/auth/pow?' + q.toString(), { credentials: 'same-origin' });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(res.status === 429 ? 'Too many attempts. Wait a minute, then try again.' : 'Could not start the security check');
  const c = parseChallenge(await res.json());
  req.onSolving?.(true);
  try {
    const number = await solve(c);
    if (number < 0) throw new Error('The security check could not be solved. Try again.');
    return base64url(JSON.stringify({ ...c, number }));
  } finally {
    req.onSolving?.(false);
  }
}
