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

/** The self-hosted upgrade window's answer: the salt and Argon2id parameters of the
 *  account's password from before OPAQUE (or a fake of the same shape). */
export interface LegacySalt { salt: string; memoryKiB: number; time: number; threads: number }

export function parseLegacySalt(value: unknown): LegacySalt {
  const v = value as Record<string, unknown> | null;
  if (!v || typeof v.salt !== 'string' || typeof v.memoryKiB !== 'number' || typeof v.time !== 'number' || typeof v.threads !== 'number') {
    throw new Error('The server sent an unreadable password setting.');
  }
  return { salt: v.salt, memoryKiB: v.memoryKiB, time: v.time, threads: v.threads };
}

/** Proves password: start sends KE1 to a login/start route; the result is KE3, or null when
 *  the password is wrong (the envelope did not open). When the envelope does not open and
 *  start answered a legacy salt, upgrade (if given) sends the old hash H with a registration
 *  request to legacy/finish; the result is then the registration record for legacy/upgrade. */
type LoginStart = (ke1: string) => Promise<{ ke2: string; ksf: KSF; legacy?: LegacySalt }>;
type LegacyUpgrade = (h: string, registrationRequest: string) => Promise<{ registrationResponse: string; registrationContext: string; ksf: KSF }>;
export function opaqueLogin(password: string, start: LoginStart): Promise<string | null>;
export function opaqueLogin(password: string, start: LoginStart, upgrade: LegacyUpgrade): Promise<string | null | { registrationRecord: string; registrationContext: string }>;
export async function opaqueLogin(
  password: string,
  start: LoginStart,
  upgrade?: LegacyUpgrade,
): Promise<string | null | { registrationRecord: string; registrationContext: string }> {
  const worker = newWorker();
  try {
    const { ke1 } = await run(worker, { op: 'loginStart', password });
    const answer = await start(String(ke1));
    const legacy = upgrade ? answer.legacy : undefined;
    const out = await run(worker, { op: 'loginFinish', ke2: answer.ke2, ksf: answer.ksf, legacy: Boolean(legacy) });
    if (!out.failed) return String(out.ke3);
    if (!legacy || !upgrade) return null;
    const { h, registrationRequest } = await run(worker, { op: 'legacy', ...legacy });
    const reg = await upgrade(String(h), String(registrationRequest));
    const { registrationRecord } = await run(worker, { op: 'regFinish', registrationResponse: reg.registrationResponse, ksf: reg.ksf });
    return { registrationRecord: String(registrationRecord), registrationContext: reg.registrationContext };
  } finally {
    worker.terminate();
  }
}
