// The self-hosted upgrade (design §4.3): the old Argon2id hash H of the password with the
// salt and parameters login/start answered, as KyIdentity stored it before OPAQUE (32 bytes).
// H is sent to legacy/finish; the password never is.
import { argon2id } from 'hash-wasm';

export interface LegacyParams { salt: string; memoryKiB: number; time: number; threads: number }

const b64url = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

export async function legacyHash(password: string, p: LegacyParams): Promise<string> {
  const h = await argon2id({ password, salt: fromB64url(p.salt), parallelism: p.threads, iterations: p.time, memorySize: p.memoryKiB, hashLength: 32, outputType: 'binary' });
  return b64url(h);
}
