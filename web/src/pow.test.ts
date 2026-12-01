import { afterEach, describe, expect, it, vi } from 'vitest';
import { apiRequest, fetchCSRF } from './api';
import { POW_HEADER, PoWSession } from './pow';
import { sha256Hex } from './sha256';

/** Runs the worker's loop in-thread: node has no Worker, the headless e2e covers the real one. */
class FakeWorker {
  static fail = false;
  onmessage: ((e: { data: { number?: number; progress?: number } }) => void) | null = null;
  onerror: (() => void) | null = null;
  postMessage(job: { salt: string; challenge: string; maxnumber: number }) {
    if (FakeWorker.fail) { queueMicrotask(() => this.onerror?.()); return; }
    let found = -1;
    for (let n = 0; n <= job.maxnumber; n++) if (sha256Hex(job.salt + n) === job.challenge) { found = n; break; }
    queueMicrotask(() => { this.onmessage?.({ data: { progress: 0.5 } }); this.onmessage?.({ data: { number: found } }); });
  }
  terminate() {}
}

function challenge(answer: number, extra: Record<string, unknown> = {}) {
  const salt = '00112233445566778899aabbccddeeff';
  return { algorithm: 'SHA-256', purpose: 'login', salt, challenge: sha256Hex(salt + answer), maxnumber: 500, expires_at: 1, signature: 'ab'.repeat(32), ...extra };
}

function respond(status: number, body: unknown) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status, json: () => Promise.resolve(body), text: () => Promise.resolve(JSON.stringify(body)) } as Response);
}

function decode(token: string): Record<string, unknown> {
  return JSON.parse(atob(token.replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>;
}

/** Answers each challenge fetch with the next answer, counting fetches. */
function stubChallenges(extra: Record<string, unknown> = {}) {
  const urls: string[] = [];
  vi.stubGlobal('Worker', FakeWorker);
  vi.stubGlobal('fetch', vi.fn((url: string) => { urls.push(url); return respond(200, challenge(urls.length * 7, extra)); }));
  return urls;
}

const flush = () => new Promise((r) => setTimeout(r, 0));

afterEach(() => {
  FakeWorker.fail = false;
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('sha256Hex', () => {
  it('matches FIPS 180-4 vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))
      .toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  });
});

describe('PoWSession', () => {
  it('solves ahead, hands the signed answer over once, and starts the next', async () => {
    const urls = stubChallenges({ busy: true, expires_in: 120 });
    const s = new PoWSession('login', 'alice');
    const states: string[] = [];
    s.subscribe((st) => states.push(st.status));
    s.start();
    await flush();
    expect(s.state).toMatchObject({ status: 'ready', busy: true, progress: 1 });
    expect(urls).toEqual(['/api/auth/pow?purpose=login&account=alice']);
    const token = await s.take();
    expect(token).not.toMatch(/[+/=]/);
    // The display hints are not part of what the server signed.
    expect(decode(token!)).toEqual({ ...challenge(7), number: 7 });
    expect(urls).toHaveLength(2);
    expect(states).toContain('solving');
    s.dispose();
  });

  it('makes a submit wait for a solve in progress', async () => {
    stubChallenges();
    const s = new PoWSession('reset');
    s.start();
    expect(s.state.status).toBe('solving');
    expect(decode((await s.take())!).number).toBe(7);
    s.dispose();
  });

  it('sends nothing when the server has the check off', async () => {
    vi.stubGlobal('fetch', vi.fn(() => respond(404, {})));
    const s = new PoWSession('login', 'alice');
    expect(await s.take()).toBeNull();
    expect(await s.take()).toBeNull();
  });

  it('fetches a fresh challenge before the old one expires, solved or not', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const urls = stubChallenges({ expires_in: 16 }); // refreshed 15 s early: after 1 s
    const s = new PoWSession('login', 'alice');
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(urls).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1000);
    expect(urls).toHaveLength(2);
    expect(decode((await s.take())!).number).toBe(14);
    s.dispose();
  });

  it('reports a solver failure and recovers on retry', async () => {
    stubChallenges();
    FakeWorker.fail = true;
    const s = new PoWSession('recovery');
    s.start();
    await expect(s.take()).rejects.toThrow('could not run');
    expect(s.state.status).toBe('error');
    FakeWorker.fail = false;
    s.start();
    expect(decode((await s.take())!).number).toBeGreaterThan(0);
    s.dispose();
  });
});

describe('PoWSession.dispose', () => {
  it('stops for good: no refresh, no new solve, take refuses', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const urls = stubChallenges({ expires_in: 16 });
    const s = new PoWSession('login', 'alice');
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    s.dispose();
    s.start();
    await vi.advanceTimersByTimeAsync(5000);
    expect(urls).toHaveLength(1);
    await expect(s.take()).rejects.toThrow('moved on');
  });
});

describe('apiRequest with a proof', () => {
  it('sends the proof and, on 428 pow_required, takes a fresh one once', async () => {
    vi.stubGlobal('window', { dispatchEvent: vi.fn() } as unknown as Window);
    const sent: Array<string | null> = [];
    vi.stubGlobal('fetch', vi.fn((path: string, init: RequestInit = {}) => {
      if (path === '/api/auth/csrf') return respond(200, { csrfToken: 't' });
      sent.push(new Headers(init.headers).get(POW_HEADER));
      return sent.length === 1 ? respond(428, { error: 'pow_required' }) : respond(200, { success: true });
    }));
    await fetchCSRF(true);
    let n = 0;
    await apiRequest('/api/auth/login', { method: 'POST', body: '{}', proof: () => Promise.resolve('proof-' + ++n) });
    expect(sent).toEqual(['proof-1', 'proof-2']);
  });
});
