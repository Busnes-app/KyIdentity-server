import { afterEach, describe, expect, it, vi } from 'vitest';
import * as opaque from '@serenity-kit/opaque';
import { legacyHash } from './legacyHash';

// Drives the real worker module (serenity-kit and hash-wasm, no mocks of either) through the
// legacy upgrade: a password that does not open the envelope keeps the password for the
// legacy step only when asked to, computes H and a registration, then forgets it.
type Scope = { location: { origin: string }; postMessage: (m: Record<string, unknown>) => void; onmessage: ((e: { data: unknown; origin: string }) => Promise<void>) | null };

async function loadWorker() {
  const out: Record<string, unknown>[] = [];
  const scope: Scope = { location: { origin: '' }, postMessage: (m) => { out.push(m); }, onmessage: null };
  vi.stubGlobal('self', scope);
  vi.resetModules();
  await import('./opaque.worker');
  const run = async (job: unknown) => { await scope.onmessage!({ data: job, origin: '' }); return out[out.length - 1]; };
  return run;
}

const ksf = { memoryKiB: 8, time: 1, threads: 1 }; // the server never checks the KSF; keep tests cheap
const cheap = { 'argon2id-custom': { memory: 8, iterations: 1, parallelism: 1 } } as const;

describe('OPAQUE worker, legacy step', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('keeps the password past a failed login only for the legacy step, then registers it', async () => {
    await opaque.ready;
    const serverSetup = opaque.server.createSetup();
    const reg = opaque.client.startRegistration({ password: 'another password' });
    const { registrationResponse } = opaque.server.createRegistrationResponse({ serverSetup, userIdentifier: 'u', registrationRequest: reg.registrationRequest });
    const { registrationRecord } = opaque.client.finishRegistration({ password: 'another password', registrationResponse, clientRegistrationState: reg.clientRegistrationState, keyStretching: cheap });

    const run = await loadWorker();
    const password = 'correct horse battery staple';
    const { ke1 } = await run({ op: 'loginStart', password }) as { ke1: string };
    const { loginResponse } = opaque.server.startLogin({ serverSetup, userIdentifier: 'u', registrationRecord, startLoginRequest: ke1 });
    expect(await run({ op: 'loginFinish', ke2: loginResponse, ksf, legacy: true })).toEqual({ failed: true });

    const salt = { salt: 'a3lpZGVudGl0eS1zYWx0IQ', memoryKiB: 65536, time: 3, threads: 4 };
    const step = await run({ op: 'legacy', ...salt }) as { h: string; registrationRequest: string };
    expect(step.h).toBe(await legacyHash(password, salt));
    expect(JSON.stringify(step)).not.toContain(password);

    const answer = opaque.server.createRegistrationResponse({ serverSetup, userIdentifier: 'u2', registrationRequest: step.registrationRequest });
    const done = await run({ op: 'regFinish', registrationResponse: answer.registrationResponse, ksf }) as { registrationRecord: string };
    expect(typeof done.registrationRecord).toBe('string');
    // The record opens with the same password: the upgrade registered what was typed.
    const login = opaque.client.startLogin({ password });
    const ke2 = opaque.server.startLogin({ serverSetup, userIdentifier: 'u2', registrationRecord: done.registrationRecord, startLoginRequest: login.startLoginRequest });
    expect(opaque.client.finishLogin({ password, loginResponse: ke2.loginResponse, clientLoginState: login.clientLoginState, keyStretching: cheap })).toBeTruthy();
    // And the worker forgot the password: another legacy step has nothing to hash.
    expect(await run({ op: 'legacy', ...salt })).toEqual({ error: true });
  });

  it('forgets the password after a failed login without the legacy flag', async () => {
    await opaque.ready;
    const run = await loadWorker();
    await run({ op: 'loginStart', password: 'some password here' });
    await run({ op: 'loginFinish', ke2: 'not-a-ke2', ksf });
    expect(await run({ op: 'legacy', salt: 'a3lpZGVudGl0eS1zYWx0IQ', memoryKiB: 8, time: 1, threads: 1 })).toEqual({ error: true });
  });
});
