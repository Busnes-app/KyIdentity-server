import { afterEach, describe, expect, it, vi } from 'vitest';
import { apiRequest, fetchCSRF } from './api';
import { POW_HEADER, solvePoW } from './pow';
import { sha256Hex } from './sha256';

/** Runs the worker's loop in-thread: node has no Worker, the headless e2e covers the real one. */
class FakeWorker {
  onmessage: ((e: { data: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  postMessage(job: { salt: string; challenge: string; maxnumber: number }) {
    let found = -1;
    for (let n = 0; n <= job.maxnumber; n++) if (sha256Hex(job.salt + n) === job.challenge) { found = n; break; }
    queueMicrotask(() => this.onmessage?.({ data: found }));
  }
  terminate() {}
}

function challenge(answer: number) {
  const salt = '00112233445566778899aabbccddeeff';
  return { algorithm: 'SHA-256', purpose: 'login', salt, challenge: sha256Hex(salt + answer), maxnumber: 500, expires_at: 1, signature: 'ab'.repeat(32) };
}

function respond(status: number, body: unknown) {
  return Promise.resolve({ ok: status >= 200 && status < 300, status, json: () => Promise.resolve(body), text: () => Promise.resolve(JSON.stringify(body)) } as Response);
}

function decode(token: string): Record<string, unknown> {
  return JSON.parse(atob(token.replace(/-/g, '+').replace(/_/g, '/'))) as Record<string, unknown>;
}

afterEach(() => {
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

describe('solvePoW', () => {
  it('asks for a challenge bound to the route and account, and returns the signed answer', async () => {
    vi.stubGlobal('Worker', FakeWorker);
    const fetchMock = vi.fn(() => respond(200, challenge(321)));
    vi.stubGlobal('fetch', fetchMock);
    const states: boolean[] = [];
    const token = await solvePoW({ purpose: 'login', account: 'alice', onSolving: (s) => states.push(s) });
    expect(fetchMock.mock.calls[0]).toEqual(['/api/auth/pow?purpose=login&account=alice', { credentials: 'same-origin' }]);
    expect(token).not.toMatch(/[+/=]/);
    expect(decode(token!)).toEqual({ ...challenge(321), number: 321 });
    expect(states).toEqual([true, false]);
  });

  it('sends nothing when the server has the check off', async () => {
    vi.stubGlobal('fetch', vi.fn(() => respond(404, {})));
    expect(await solvePoW({ purpose: 'login' })).toBeNull();
  });
});

describe('apiRequest with pow', () => {
  it('sends the proof and, on 428 pow_required, solves a fresh one once', async () => {
    vi.stubGlobal('window', { dispatchEvent: vi.fn() } as unknown as Window);
    vi.stubGlobal('Worker', FakeWorker);
    const sent: Array<string | null> = [];
    let challenges = 0;
    vi.stubGlobal('fetch', vi.fn((path: string, init: RequestInit = {}) => {
      if (path === '/api/auth/csrf') return respond(200, { csrfToken: 't' });
      if (path.startsWith('/api/auth/pow?')) return respond(200, challenge(++challenges));
      sent.push(new Headers(init.headers).get(POW_HEADER));
      return sent.length === 1 ? respond(428, { error: 'pow_required' }) : respond(200, { success: true });
    }));
    await fetchCSRF(true);
    await apiRequest('/api/auth/login', { method: 'POST', body: '{}', pow: { purpose: 'login', account: 'alice' } });
    expect(sent).toHaveLength(2);
    expect(decode(sent[0]!).number).toBe(1);
    expect(decode(sent[1]!).number).toBe(2);
  });
});
