// OPAQUE (RFC 9807) client in a worker (see opaque.ts). The password and the protocol state
// live only here; the page relays the blinded messages. The server never receives the
// password or anything it could test a guess against offline.
import * as opaque from '@serenity-kit/opaque';
import { legacyHash } from './legacyHash';

interface KSF { memoryKiB: number; time: number; threads: number }
type Job =
  | { op: 'regStart' | 'loginStart'; password: string }
  | { op: 'regFinish'; registrationResponse: string; ksf: KSF }
  | { op: 'loginFinish'; ke2: string; ksf: KSF; legacy?: boolean }
  // The self-hosted upgrade: the old Argon2id hash H with the account's stored salt, and a
  // registration of the same password. H is a value the server already stores (design §4).
  | { op: 'legacy'; salt: string; memoryKiB: number; time: number; threads: number };


const scope = self as unknown as { onmessage: ((e: MessageEvent<Job>) => void) | null; postMessage(m: unknown): void };
let password = '';
let state = '';

function stretching(k: KSF) {
  return { 'argon2id-custom': { memory: k.memoryKiB, iterations: k.time, parallelism: k.threads } } as const;
}

scope.onmessage = async (e) => {
  if (e.origin && e.origin !== self.location.origin) return;
  await opaque.ready;
  const job = e.data;
  let keep = false; // a failed login keeps the password only for the legacy step
  try {
    switch (job.op) {
      case 'regStart': {
        password = job.password;
        const r = opaque.client.startRegistration({ password });
        state = r.clientRegistrationState;
        scope.postMessage({ registrationRequest: r.registrationRequest });
        return;
      }
      case 'regFinish': {
        const r = opaque.client.finishRegistration({ password, registrationResponse: job.registrationResponse, clientRegistrationState: state, keyStretching: stretching(job.ksf) });
        scope.postMessage({ registrationRecord: r.registrationRecord });
        return;
      }
      case 'loginStart': {
        password = job.password;
        const r = opaque.client.startLogin({ password });
        state = r.clientLoginState;
        scope.postMessage({ ke1: r.startLoginRequest });
        return;
      }
      case 'loginFinish': {
        const r = opaque.client.finishLogin({ password, loginResponse: job.ke2, clientLoginState: state, keyStretching: stretching(job.ksf) });
        keep = !r && job.legacy === true;
        scope.postMessage(r ? { ke3: r.finishLoginRequest } : { failed: true });
        return;
      }
      case 'legacy': {
        if (!password) throw new Error('no password held'); // only right after a failed login
        const h = await legacyHash(password, job);
        const r = opaque.client.startRegistration({ password });
        state = r.clientRegistrationState;
        keep = true;
        scope.postMessage({ h, registrationRequest: r.registrationRequest });
        return;
      }
    }
  } catch {
    scope.postMessage({ error: true });
  } finally {
    if (!keep && (job.op === 'regFinish' || job.op === 'loginFinish' || job.op === 'legacy')) password = state = '';
  }
};
