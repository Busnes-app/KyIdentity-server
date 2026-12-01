/**
 * The proof-of-work check (server: internal/auth/pow.go, contract docs/PROOF-OF-WORK.md).
 * A page opens a PoWSession for its route as soon as it can name the account, so the
 * Web Worker usually finishes while the user is still typing. Submitting takes the proof,
 * waiting for it if needed, and a fresh one starts for the next attempt. A challenge marked
 * busy is shown as a visible check (PoWCheck) and holds the submit button; that is only a
 * hint, the server refuses a request without a valid proof whatever the page shows.
 * Ported from ky_server_base's CaptchaWidget, which solved on the page's thread.
 */
import { useCallback, useEffect, useRef, useState } from 'react';

export const POW_HEADER = 'KyIdentity-PoW';

interface Challenge {
  algorithm: string; purpose: string; salt: string; challenge: string; maxnumber: number;
  expires_at: number; signature: string; busy?: boolean; expires_in?: number;
}

export interface PoWState {
  status: 'idle' | 'solving' | 'ready' | 'error';
  /** The server asked for a visible check: show it and hold the submit button until ready. */
  busy: boolean;
  /** Share of the range searched, 0 to 1. The answer can turn up anywhere in it. */
  progress: number;
  /** A submit has waited more than a second for an invisible check. */
  slow: boolean;
  error?: string;
}

const idle: PoWState = { status: 'idle', busy: false, progress: 0, slow: false };

function parseChallenge(raw: unknown): Challenge {
  const v = (typeof raw === 'object' && raw !== null ? raw : {}) as Record<string, unknown>;
  if (v.algorithm !== 'SHA-256' || typeof v.purpose !== 'string' || typeof v.salt !== 'string' ||
    typeof v.challenge !== 'string' || typeof v.maxnumber !== 'number' || typeof v.expires_at !== 'number' ||
    typeof v.signature !== 'string') throw new Error('The server sent an unreadable security check');
  return {
    algorithm: v.algorithm, purpose: v.purpose, salt: v.salt, challenge: v.challenge, maxnumber: v.maxnumber,
    expires_at: v.expires_at, signature: v.signature, busy: v.busy === true,
    expires_in: typeof v.expires_in === 'number' ? v.expires_in : undefined,
  };
}

function base64url(text: string): string {
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Refresh this long before expiry, so a proof is never sent with seconds to spare. */
const refreshMargin = 15;

/**
 * One route's proof, kept ready. start() fetches and solves a challenge, and again shortly
 * before it would expire, unused or mid-solve. take() hands the proof over once.
 */
export class PoWSession {
  state: PoWState = idle;
  private run = 0;
  private worker: Worker | null = null;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private token: string | null = null;
  private off = false;
  private disposed = false;
  private waiters: Array<{ resolve: () => void; reject: (e: Error) => void }> = [];
  private listeners = new Set<(s: PoWState) => void>();

  constructor(readonly purpose: string, readonly account?: string) {}

  subscribe(fn: (s: PoWState) => void): () => void {
    this.listeners.add(fn);
    return () => { this.listeners.delete(fn); };
  }

  private set(patch: Partial<PoWState>) {
    this.state = { ...this.state, ...patch };
    for (const fn of this.listeners) fn(this.state);
  }

  private settle(err?: Error) {
    const waiters = this.waiters;
    this.waiters = [];
    for (const w of waiters) err ? w.reject(err) : w.resolve();
  }

  private stop() {
    this.run++;
    this.worker?.terminate();
    this.worker = null;
    clearTimeout(this.timer);
  }

  /** Fetch and solve a fresh challenge, dropping any earlier one. */
  start(): void {
    if (this.disposed) return;
    this.stop();
    const run = this.run;
    this.token = null;
    this.set({ status: 'solving', progress: 0, error: undefined });
    void this.solve(run).catch((err: unknown) => {
      if (run !== this.run) return;
      const error = err instanceof Error ? err.message : 'The security check failed';
      this.set({ status: 'error', error });
      this.settle(new Error(error));
    });
  }

  private async solve(run: number) {
    const q = new URLSearchParams({ purpose: this.purpose });
    if (this.account) q.set('account', this.account);
    const res = await fetch('/api/auth/pow?' + q.toString(), { credentials: 'same-origin' });
    if (run !== this.run) return;
    if (res.status === 404) { // the check is off on this server
      this.off = true;
      this.set({ status: 'ready', busy: false, progress: 1 });
      this.settle();
      return;
    }
    if (!res.ok) throw new Error(res.status === 429 ? 'Too many attempts. Wait a minute, then try again.' : 'Could not start the security check');
    const c = parseChallenge(await res.json());
    if (run !== this.run) return;
    this.set({ busy: c.busy === true });
    // Expired while solving or unused: start again, without anyone asking.
    const life = Math.max(1, (c.expires_in ?? 120) - refreshMargin);
    this.timer = setTimeout(() => { if (run === this.run) this.start(); }, life * 1000);
    const number = await new Promise<number>((resolve, reject) => {
      const worker = new Worker(new URL('./pow.worker.ts', import.meta.url), { type: 'module' });
      this.worker = worker;
      worker.onmessage = (e: MessageEvent<{ number?: number; progress?: number }>) => {
        if (run !== this.run) return;
        if (typeof e.data.progress === 'number') this.set({ progress: e.data.progress });
        if (typeof e.data.number === 'number') { worker.terminate(); resolve(e.data.number); }
      };
      worker.onerror = () => { worker.terminate(); reject(new Error('The security check could not run in this browser')); };
      worker.postMessage({ salt: c.salt, challenge: c.challenge, maxnumber: c.maxnumber });
    });
    if (run !== this.run) return;
    if (number < 0) throw new Error('The security check could not be solved');
    const { busy: _busy, expires_in: _expiresIn, ...signed } = c;
    this.token = base64url(JSON.stringify({ ...signed, number }));
    this.set({ status: 'ready', progress: 1 });
    this.settle();
  }

  /** The proof for one request, waiting for the solve if needed; null when the check is off. */
  take = async (): Promise<string | null> => {
    if (this.disposed) throw new Error('The page moved on');
    if (this.off) return null;
    if (this.state.status === 'idle' || this.state.status === 'error') this.start();
    if (this.state.status !== 'ready' || this.token === null) {
      const slow = setTimeout(() => this.set({ slow: true }), 1000);
      try {
        await new Promise<void>((resolve, reject) => this.waiters.push({ resolve, reject }));
      } finally {
        clearTimeout(slow);
        this.set({ slow: false });
      }
      return this.take();
    }
    const token = this.token;
    this.start(); // ready for the next attempt (a wrong password, say)
    return token;
  };

  dispose(): void {
    this.disposed = true;
    this.stop();
    this.settle(new Error('The page moved on'));
    this.listeners.clear();
  }
}

/**
 * A PoWSession for purpose while active, restarted when the account changes (after a pause in
 * typing, so each keystroke is not a challenge). A route that names an account starts only
 * once one is typed. take() always works, starting a solve if none is running.
 */
export function usePoW(purpose: string, active: boolean, account?: string) {
  const needsAccount = account !== undefined;
  const [settled, setSettled] = useState(account);
  useEffect(() => {
    const t = setTimeout(() => setSettled(account), 400);
    return () => clearTimeout(t);
  }, [account]);
  const session = useRef<PoWSession | null>(null);
  const [state, setState] = useState<PoWState>(idle);
  const key = needsAccount ? settled?.trim() ?? '' : '';

  // One session at a time, whoever made it: replacing one (here or in take) disposes it.
  const replace = useCallback((next: PoWSession | null) => {
    session.current?.dispose();
    session.current = next;
    next?.subscribe(setState);
  }, []);

  useEffect(() => {
    if (!active || (needsAccount && !key)) { replace(null); setState(idle); return; }
    // take() may already have started one for this account while the typing pause ran.
    if (session.current && session.current.account === (needsAccount ? key : undefined)) return;
    const s = new PoWSession(purpose, needsAccount ? key : undefined);
    replace(s);
    s.start();
  }, [purpose, active, needsAccount, key, replace]);
  useEffect(() => () => replace(null), [replace]);

  const take = useCallback(async () => {
    // Typed and submitted inside the pause: use the account as sent, not the stale one.
    const wanted = needsAccount ? (account ?? '').trim() : '';
    let s = session.current;
    if (!s || (needsAccount && s.account !== wanted)) {
      s = new PoWSession(purpose, needsAccount ? wanted : undefined);
      replace(s);
    }
    return s.take();
  }, [purpose, needsAccount, account, replace]);
  const retry = useCallback(() => session.current?.start(), []);
  // A busy check holds the submit button until its proof is ready.
  const blocked = state.busy && state.status !== 'ready';
  return { state, take, retry, blocked };
}
