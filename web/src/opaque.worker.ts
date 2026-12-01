// OPAQUE (RFC 9807) client in a worker (see opaque.ts). The password and the protocol state
// live only here; the page relays the blinded messages. The server never receives the
// password or anything it could test a guess against offline.
import * as opaque from '@serenity-kit/opaque';

interface KSF { memoryKiB: number; time: number; threads: number }
type Job =
  | { op: 'regStart' | 'loginStart'; password: string }
  | { op: 'regFinish'; registrationResponse: string; ksf: KSF }
  | { op: 'loginFinish'; ke2: string; ksf: KSF };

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
        scope.postMessage(r ? { ke3: r.finishLoginRequest } : { failed: true });
        return;
      }
    }
  } catch {
    scope.postMessage({ error: true });
  } finally {
    if (job.op === 'regFinish' || job.op === 'loginFinish') password = state = '';
  }
};
