import { xwingMarker, xwingPacketBytes, xwingPublicKeyBytes } from './pqCrypto';
import { ApiError, apiJson, apiRequest, isRecord } from './api';
import { buildHandoffErrorURL, decodeKeyringBytes, handoffKeyLength, isKeyringID } from './keyringCrypto';
import type { RingContext } from './keyringCrypto';

const base = '/api/user/keyring';

export type KeyringAppKey = {
  key_version: number;
  sealed: string;
};

export type KeyringHandoffDetails = RingContext & {
  client_id: string;
  app_name: string;
  redirect_uri: string;
  state: string;
  keyring_pk: string;
  nonce: string;
  wrappers: WrapperInfo[];
  app_key: KeyringAppKey | null;
  native_callback: boolean;
  expires_in_ms: number;
};

export type KeyringHandoffCompletion = {
  redirect_uri: string;
  code: string;
  state: string;
};

export type KeyringHandoffCancellation = {
  redirect_uri: string;
  state: string;
};

export const ringPaths = {
  status: base,
  wrappers: base + '/wrappers',
  wrapper: (id: string) => base + '/wrappers/' + id,
  recovery: base + '/recovery',
  app: (client: string) => base + '/apps/' + encodeURIComponent(client),
  transfers: base + '/transfers',
  transfer: (id: string) => base + '/transfers/' + id,
  handoff: (id: string) => base + '/handoff/' + encodeURIComponent(id),
  handoffComplete: (id: string) => base + '/handoff/' + encodeURIComponent(id) + '/complete',
  handoffProvision: (id: string) => base + '/handoff/' + encodeURIComponent(id) + '/provision-app',
};

function field(value: unknown, name: string) {
  if (!isRecord(value) || typeof value[name] !== 'string') throw new Error('Invalid keyring response.');
  return value[name];
}

function encoded(value: unknown, name: string, length: number) {
  const result = field(value, name);
  decodeKeyringBytes(result, length);
  return result;
}

export function credentialBytes(credential: string) {
  const length = Math.floor(credential.length * 6 / 8);
  if (length < 1 || length > 768) throw new Error('Invalid passkey credential ID.');
  return decodeKeyringBytes(credential, length);
}

function wrapperInfo(value: unknown) {
  const id = field(value, 'id');
  if (!isKeyringID(id)) throw new Error('Invalid wrapper ID.');
  const kind = field(value, 'kind');
  switch (kind) {
    case 'device': return { kind, id } as const;
    case 'recovery': return { kind, id } as const;
    case 'prf': {
      const credential_id = field(value, 'credential_id');
      credentialBytes(credential_id);
      return { kind, id, credential_id } as const;
    }
    default: throw new Error('Unknown wrapper type.');
  }
}

export type WrapperInfo = ReturnType<typeof wrapperInfo>;
export type RingStatus = RingContext & { wrappers: WrapperInfo[] };

export function loadRing() {
  return apiJson(ringPaths.status, (value): RingStatus => {
    const issuer = field(value, 'issuer');
    const org_id = field(value, 'org_id');
    const user_id = field(value, 'user_id');
    const keyring_version = field(value, 'keyring_version');
    if (!issuer || !org_id || !user_id || (keyring_version !== '' && !isKeyringID(keyring_version)) ||
        !isRecord(value) || !Array.isArray(value.wrappers) || value.wrappers.length > 17) throw new Error('Invalid keyring status.');
    return { issuer, org_id, user_id, keyring_version, wrappers: value.wrappers.map(wrapperInfo) };
  });
}

export function fetchWrapper(info: WrapperInfo, capability?: string) {
  return apiJson(ringPaths.wrapper(info.id), value => {
    const wrapper = wrapperInfo(value);
    if (wrapper.id !== info.id || wrapper.kind !== info.kind) throw new Error('This wrapper has changed.');
    return encoded(value, 'sealed', 60);
  }, { headers: capability ? { 'X-Ky-Keyring-Device': capability } : undefined });
}

export function loadHandoff(id: string) {
  return apiJson(ringPaths.handoff(id), (value): KeyringHandoffDetails => {
    const issuer = field(value, 'issuer');
    const org_id = field(value, 'org_id');
    const user_id = field(value, 'user_id');
    const keyring_version = field(value, 'keyring_version');
    const client_id = field(value, 'client_id');
    const app_name = field(value, 'app_name');
    const redirect_uri = field(value, 'redirect_uri');
    const state = field(value, 'state');
    const keyring_pk = field(value, 'keyring_pk');
    handoffKeyLength(keyring_pk);
    const nonce = field(value, 'nonce');
    if (!issuer || !org_id || !user_id || !client_id || !redirect_uri ||
        (keyring_version !== '' && !isKeyringID(keyring_version)) ||
        !isRecord(value) || !Array.isArray(value.wrappers) || value.wrappers.length > 17) {
      throw new Error('Invalid handoff response.');
    }

    let app_key: KeyringAppKey | null = null;
    if (value.app_key !== null && value.app_key !== undefined) {
      if (!isRecord(value.app_key) || !Number.isSafeInteger(value.app_key.key_version) ||
          Number(value.app_key.key_version) < 1 || Number(value.app_key.key_version) > 2147483647 ||
          typeof value.app_key.sealed !== 'string') {
        throw new Error('Invalid app key response.');
      }
      if (value.app_key.sealed !== '') decodeKeyringBytes(value.app_key.sealed, 60);
      app_key = { key_version: Number(value.app_key.key_version), sealed: value.app_key.sealed };
    }

    const rawExpires = value.expires_in_ms;
    const expires_in_ms = typeof rawExpires === 'number' && Number.isFinite(rawExpires) && rawExpires >= 0
      ? Math.min(Math.floor(rawExpires), 600_000)
      : 600_000;

    return {
      issuer,
      org_id,
      user_id,
      keyring_version,
      client_id,
      app_name: app_name || client_id,
      redirect_uri,
      state,
      keyring_pk,
      nonce,
      wrappers: value.wrappers.map(wrapperInfo),
      app_key,
      native_callback: value.native_callback === true,
      expires_in_ms,
    };
  });
}

// The capability proves this browser holds an active device wrapper, and a step-up for this
// request proves the user where there is none; the server, not the browser, decides from
// them whether the key was delivered.
export function completeHandoff(id: string, capability?: string, stepUpToken?: string) {
  return apiJson(ringPaths.handoffComplete(id), (value): KeyringHandoffCompletion => ({
    redirect_uri: field(value, 'redirect_uri'),
    code: field(value, 'code'),
    state: field(value, 'state'),
  }), { method: 'POST', headers: capability ? { 'X-Ky-Keyring-Device': capability } : undefined, stepUpToken });
}

/** Creates the app's first key (v1) with no prompt. 403: no proof of delivery; 409: a key or revoked slot exists. */
export function provisionApp(id: string, payload: KeyringAppKey & Pick<RingContext, 'keyring_version'>, capability: string) {
  return apiRequest(ringPaths.handoffProvision(id), {
    method: 'POST', body: JSON.stringify(payload), headers: { 'X-Ky-Keyring-Device': capability },
  });
}

export function cancelHandoff(id: string) {
  return apiJson(ringPaths.handoff(id), (value): KeyringHandoffCancellation => ({
    redirect_uri: field(value, 'redirect_uri'),
    state: field(value, 'state'),
  }), { method: 'DELETE' });
}

// Outcome of completing a handoff. `retry`: the interaction was not consumed, so the
// page may load it again. `restart`: it was consumed; only a fresh sign-in from the app
// helps. `restart` is the app's error redirect (no code) or null if even that is invalid.
export type HandoffOutcome =
  | { kind: 'redirect'; target: string }
  | { kind: 'retry'; error: unknown }
  | { kind: 'restart'; error: unknown; restart: string | null };

export async function finishHandoff(
  complete: () => Promise<KeyringHandoffCompletion>,
  build: (done: KeyringHandoffCompletion) => Promise<string> | string,
): Promise<HandoffOutcome> {
  let done: KeyringHandoffCompletion;
  try {
    done = await complete();
  } catch (error) {
    return { kind: 'retry', error };
  }
  try {
    return { kind: 'redirect', target: await build(done) };
  } catch (error) {
    return { kind: 'restart', error, restart: restartURL(done) };
  }
}

// OAuth error redirect (no code) telling the app to start a fresh sign-in; null if unusable.
export function restartURL(target: { redirect_uri: string; state: string }): string | null {
  try {
    return buildHandoffErrorURL(target.redirect_uri, target.state, 'server_error', 'Keyring handoff failed. Sign in again.');
  } catch {
    return null;
  }
}

export function saveAppKey(client: string, payload: KeyringAppKey & Pick<RingContext, 'keyring_version'>, stepUpToken?: string) {
  return apiRequest(ringPaths.app(client), {
    method: 'PUT',
    stepUpToken,
    body: JSON.stringify(payload),
  });
}

// KYT3 responses: each parser accepts exactly its documented fields, so a server that
// adds, drops or reshapes one is refused rather than read.
function exact(value: unknown, required: string[], optional: string[] = []) {
  if (!isRecord(value)) throw new Error('Invalid keyring response.');
  const keys = Object.keys(value);
  if (required.some(k => !keys.includes(k)) || keys.some(k => !required.includes(k) && !optional.includes(k))) {
    throw new Error('Invalid keyring response.');
  }
  return value;
}

function unixTime(value: Record<string, unknown>, name: string) {
  const v = value[name];
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) throw new Error('Invalid keyring response.');
  return v;
}

export type ListedTransfer = { id: string; recipient_key: string; commit: string; signed_in_at: number; expires_at: number };

function listedTransfer(value: unknown): ListedTransfer {
  const entry = exact(value, ['id', 'recipient_key', 'commit', 'signed_in_at', 'expires_at']);
  const id = field(entry, 'id');
  if (!isKeyringID(id)) throw new Error('Invalid keyring response.');
  return {
    id, recipient_key: encoded(entry, 'recipient_key', xwingPublicKeyBytes), commit: encoded(entry, 'commit', 32),
    signed_in_at: unixTime(entry, 'signed_in_at'), expires_at: unixTime(entry, 'expires_at'),
  };
}

/** Pending requests from this account's other sessions; needs this browser's device capability. */
export function listTransfers(capability: string) {
  return apiJson(ringPaths.transfers, value => {
    const body = exact(value, ['transfers']);
    if (!Array.isArray(body.transfers) || body.transfers.length > 4) throw new Error('Invalid keyring response.');
    return body.transfers.map(listedTransfer);
  }, { headers: { 'X-Ky-Keyring-Device': capability } });
}

export type TransferState = 'pending' | 'nonce_set' | 'revealed' | 'approved' | 'denied' | 'cancelled' | 'expired';
const withNonce = ['nonce_set', 'revealed', 'approved'];
const ended = ['denied', 'cancelled', 'expired'];

/** The requesting session's view: the state, and n_a with vk_a exactly when set. */
export function transferStatus(id: string) {
  return apiJson(ringPaths.transfer(id), (value): { state: TransferState; n_a?: string; vk_a?: string } => {
    const state = field(value, 'state') as TransferState;
    if (withNonce.includes(state)) {
      const body = exact(value, ['state', 'n_a', 'vk_a']);
      return { state, n_a: encoded(body, 'n_a', 32), vk_a: encoded(body, 'vk_a', 32) };
    }
    if (state !== 'pending' && !ended.includes(state)) throw new Error('Invalid keyring response.');
    exact(value, ['state']);
    return { state };
  });
}

export function requestTransfer(body: { keyring_version: string; id: string; recipient_key: string; commit: string }) {
  return apiJson(ringPaths.transfers, value => unixTime(exact(value, ['expires_at']), 'expires_at'), {
    method: 'POST', body: JSON.stringify(body),
  });
}

export function setTransferNonce(id: string, body: { n_a: string; vk_a: string }, capability: string) {
  return writeRing(ringPaths.transfer(id) + '/nonce', 'PUT', body, undefined, capability);
}

export function revealTransfer(id: string, nN: string) {
  return writeRing(ringPaths.transfer(id) + '/reveal', 'POST', { n_n: nN });
}

/** The bound approver reads n_N alone; 409 means the new browser has not revealed yet. */
export function readReveal(id: string, capability: string) {
  return apiJson(ringPaths.transfer(id) + '/reveal', value => encoded(exact(value, ['n_n']), 'n_n', 32),
    { headers: { 'X-Ky-Keyring-Device': capability } });
}

export function approveTransfer(id: string, body: { sender_key: string; sealed: string; signature: string }, stepUpToken: string, capability: string) {
  return writeRing(ringPaths.transfer(id) + '/approve', 'PUT', body, stepUpToken, capability);
}

/** Cancels this session's own request, or with a capability denies another session's. */
export function endTransfer(id: string, capability?: string) {
  return writeRing(ringPaths.transfer(id), 'DELETE', undefined, undefined, capability);
}

export function claimTransfer(id: string) {
  return apiJson(ringPaths.transfer(id) + '/claim', value => {
    const body = exact(value, ['sender_key', 'sealed', 'signature']);
    if (field(body, 'sender_key') !== xwingMarker) throw new Error('Unsupported transfer format. Reload both browsers.');
    return { sender_key: xwingMarker, sealed: encoded(body, 'sealed', xwingPacketBytes), signature: encoded(body, 'signature', 64) };
  }, { method: 'POST' });
}

export function writeRing(path: string, method: 'POST' | 'PUT' | 'DELETE', body?: object, stepUpToken?: string, capability?: string) {
  return apiRequest(path, {
    method, stepUpToken, body: body === undefined ? undefined : JSON.stringify(body),
    headers: capability ? { 'X-Ky-Keyring-Device': capability } : undefined,
  });
}

/** Replaces a transfer's bare 404 ("This keyring item is unavailable.") with what the user should do. */
export async function explainMissing<T>(work: Promise<T>, message: string): Promise<T> {
  try {
    return await work;
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) throw new Error(message);
    throw err;
  }
}

// What the new browser says when its request ends. A missing request is never "denied".
export const TRANSFER_ENDED = 'This request ended. Start again from this browser.';
export const TRANSFER_DENIED = 'Denied on your other browser.';
export const TRANSFER_EXPIRED = 'This request expired. Start again from this browser.';
export const TRANSFER_NOT_CONFIRMED = 'You didn’t confirm your identity, so this browser didn’t use the approval. Start again from this browser.';
