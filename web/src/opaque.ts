// OPAQUE password steps for every page that sets or proves a password. The work runs in
// opaque.worker.ts; these helpers relay its messages to the server routes. Nothing here
// sends a password: the server never receives one (docs/superpowers/specs/2026-12-01-opaque-design.md).

export interface KSF { memoryKiB: number; time: number; threads: number }

export function parseKSF(value: unknown): KSF {
  const v = value as Record<string, unknown> | null;
  if (!v || typeof v.memoryKiB !== 'number' || typeof v.time !== 'number' || typeof v.threads !== 'number') {
    throw new Error('The server sent an unreadable password setting.');
  }
  return { memoryKiB: v.memoryKiB, time: v.time, threads: v.threads };
}

function run(worker: Worker, job: unknown): Promise<Record<string, string | boolean>> {
  return new Promise((resolve, reject) => {
    worker.onmessage = (e: MessageEvent<Record<string, string | boolean>>) => (e.data.error ? reject(new Error('Password processing failed.')) : resolve(e.data));
    worker.onerror = () => reject(new Error('Password processing failed.'));
    worker.postMessage(job);
  });
}

function newWorker() {
  return new Worker(new URL('./opaque.worker.ts', import.meta.url), { type: 'module' });
}

/** Registers password: exchange sends the request to a register/start route and returns its
 *  answer. The result is the body the matching finish route takes (the server's context is
 *  passed back untouched). */
export async function opaqueRegister(
  password: string,
  exchange: (registrationRequest: string) => Promise<{ registrationResponse: string; registrationContext: string; ksf: KSF }>,
): Promise<{ registrationRecord: string; registrationContext: string }> {
  const worker = newWorker();
  try {
    const { registrationRequest } = await run(worker, { op: 'regStart', password });
    const answer = await exchange(String(registrationRequest));
    const { registrationRecord } = await run(worker, { op: 'regFinish', registrationResponse: answer.registrationResponse, ksf: answer.ksf });
    return { registrationRecord: String(registrationRecord), registrationContext: answer.registrationContext };
  } finally {
    worker.terminate();
  }
}

/** Proves password: start sends KE1 to a login/start route; the result is KE3, or null when
 *  the password is wrong (the envelope did not open). */
export async function opaqueLogin(
  password: string,
  start: (ke1: string) => Promise<{ ke2: string; ksf: KSF }>,
): Promise<string | null> {
  const worker = newWorker();
  try {
    const { ke1 } = await run(worker, { op: 'loginStart', password });
    const answer = await start(String(ke1));
    const out = await run(worker, { op: 'loginFinish', ke2: answer.ke2, ksf: answer.ksf });
    return out.failed ? null : String(out.ke3);
  } finally {
    worker.terminate();
  }
}
