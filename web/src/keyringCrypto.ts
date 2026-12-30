import { newXwingPair, openXwing, sealXwing, xwingMarker, xwingPacketBytes, xwingPublicKeyBytes } from './pqCrypto';

export type RingContext = {
  issuer: string;
  org_id: string;
  user_id: string;
  keyring_version: string;
};

export type WrapperKind = 'device' | 'recovery' | 'prf';

const domain = 'ky-keyring/1';
const zeroSalt = new Uint8Array(32);
const utf8 = new TextEncoder();

export const newKeyringSecret = () => crypto.getRandomValues(new Uint8Array(32));

export function encodeKeyringBytes(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function decodeKeyringBytes(text: string, length: number): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(text) || text.length !== Math.ceil(length * 8 / 6)) {
    throw new Error('Invalid keyring encoding.');
  }
  const bytes = Uint8Array.from(atob(text.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
  if (bytes.length !== length || encodeKeyringBytes(bytes) !== text) throw new Error('Invalid keyring encoding.');
  return bytes;
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function formatRecoveryKey(secret: Uint8Array): string {
  return 'KYR1-' + (hex(secret).toUpperCase().match(/.{8}/g) ?? []).join('-');
}

export function parseRecoveryKey(code: string): Uint8Array<ArrayBuffer> {
  const normalized = code.trim().toUpperCase();
  if (!/^KYR1(?:-[0-9A-F]{8}){8}$/.test(normalized)) throw new Error('Enter the full KYR1 key from your Emergency Kit.');
  const pairs = normalized.slice(5).replaceAll('-', '').match(/.{2}/g) ?? [];
  return Uint8Array.from(pairs, p => Number.parseInt(p, 16));
}

export function keyringScope(c: RingContext) {
  return [c.issuer, c.org_id, c.user_id, c.keyring_version];
}

function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xD800 && c <= 0xDBFF) {
      if (i + 1 >= s.length) return true;
      const next = s.charCodeAt(i + 1);
      if (next < 0xDC00 || next > 0xDFFF) return true;
      i += 1;
    } else if (c >= 0xDC00 && c <= 0xDFFF) {
      return true;
    }
  }
  return false;
}

function transcript(parts: (string | number)[]) {
  for (const part of parts) {
    if (typeof part === 'string' && hasLoneSurrogate(part)) {
      throw new Error('Invalid transcript string: unpaired UTF-16 surrogate.');
    }
  }
  return utf8.encode(JSON.stringify(parts));
}

function aad(c: RingContext, kind: string, ...parts: (string | number)[]) {
  return transcript([domain, kind, ...keyringScope(c), ...parts]);
}

export function importKeyringSecret(bytes: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
}

async function wrapKey(material: CryptoKey, info: Uint8Array<ArrayBuffer>, salt = zeroSalt) {
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info }, material,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function seal(material: CryptoKey, plaintext: Uint8Array<ArrayBuffer>, info: Uint8Array<ArrayBuffer>, salt = zeroSalt) {
  const key = await wrapKey(material, info, salt);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: info }, key, plaintext);
  const packed = new Uint8Array(60);
  packed.set(iv);
  packed.set(new Uint8Array(ciphertext), iv.length);
  return encodeKeyringBytes(packed);
}

async function open(material: CryptoKey, packet: string, info: Uint8Array<ArrayBuffer>, salt = zeroSalt) {
  const key = await wrapKey(material, info, salt);
  const bytes = decodeKeyringBytes(packet, 60);
  return new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: info }, key, bytes.subarray(12)));
}

export type WrapperBinding = { context: RingContext; id: string; kind: WrapperKind };

export function wrapRoot(binding: WrapperBinding, material: CryptoKey, root: Uint8Array<ArrayBuffer>) {
  return seal(material, root, aad(binding.context, 'wrapper', binding.id, binding.kind));
}

export function unwrapRoot(binding: WrapperBinding, material: CryptoKey, sealed: string) {
  return open(material, sealed, aad(binding.context, 'wrapper', binding.id, binding.kind));
}

type AppBinding = { context: RingContext; client: string; version: number };

export async function newWrappedAppKey(binding: AppBinding, root: Uint8Array<ArrayBuffer>) {
  const subkey = newKeyringSecret();
  const material = await importKeyringSecret(root);
  return { subkey, sealed: await seal(material, subkey, aad(binding.context, 'app', binding.client, binding.version)) };
}

export async function unwrapAppKey(binding: AppBinding, root: Uint8Array<ArrayBuffer>, sealed: string) {
  return open(await importKeyringSecret(root), sealed, aad(binding.context, 'app', binding.client, binding.version));
}

export async function newDeviceCapability() {
  const capability = encodeKeyringBytes(newKeyringSecret());
  const digest = await crypto.subtle.digest('SHA-256', utf8.encode(capability));
  return { capability, device_hash: hex(new Uint8Array(digest)) };
}

async function transferPair() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  return { point: encodeKeyringBytes(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))), privateKey: pair.privateKey };
}

async function transferMaterial(privateKey: CryptoKey, peer: string) {
  const publicKey = await crypto.subtle.importKey('raw', decodeKeyringBytes(peer, 65),
    { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256));
  try {
    return await importKeyringSecret(shared);
  } finally {
    shared.fill(0);
  }
}

export function isKeyringID(text: unknown): text is string {
  return typeof text === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(text);
}

// KYT3 (docs/KEYRING.md "Approve a new device"): commit, nonce, reveal, then both
// browsers show a six-digit number. Each browser builds T from its own account context
// and pins every value the server relayed; nothing here reads a later server copy.

export const transferNonceBytes = 32;
const sasLimit = 4_294_000_000; // the largest multiple of 10^6 below 2^32

/** Thrown when a pinned value changes or a check fails: the request ends for good. */
export class TransferTampered extends Error {
  constructor(message = 'That request ended unexpectedly.') {
    super(message);
  }
}

export function transferTranscript(context: RingContext, id: string, recipient_key: string) {
  return aad(context, 'transfer-sas/3', id, recipient_key);
}

function labelled(label: string, transcript: Uint8Array, ...values: Uint8Array[]) {
  const parts = [utf8.encode(label), new Uint8Array([0]), transcript, new Uint8Array([0]), ...values];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

async function sha256(data: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}

export async function transferCommit(transcript: Uint8Array, nN: Uint8Array) {
  return encodeKeyringBytes(await sha256(labelled('kyidentity/keyring-transfer/3/commit', transcript, nN)));
}

/** The six digits both browsers show, or an error in the ~7e-30 case where no word fits. */
export async function transferSAS(transcript: Uint8Array, nN: Uint8Array, nA: Uint8Array, vkA: Uint8Array) {
  const h = new DataView((await sha256(labelled('kyidentity/keyring-transfer/3/sas', transcript, nN, nA, vkA))).buffer);
  for (let i = 0; i < 8; i += 1) {
    const w = h.getUint32(4 * i);
    if (w < sasLimit) return String(w % 1_000_000).padStart(6, '0');
  }
  throw new TransferTampered();
}

export const formatSAS = (sas: string) => sas.slice(0, 3) + ' ' + sas.slice(3);

function transferInfo(transcript: Uint8Array, nN: Uint8Array, nA: Uint8Array, vkA: Uint8Array) {
  return labelled('kyidentity/keyring-transfer/3', transcript, nN, nA, vkA);
}

// The approver signs the sealed packet with a key made for this one transfer, whose public
// half N pinned with n_A and both numbers include. HPKE alone does not say who sealed it.
// Ed25519 needs to resist forgery only for the transfer's minutes, so no post-quantum
// signature is needed here: nothing it protects can be recorded now and forged later.
const signing = { name: 'Ed25519' } as const;
export const transferSignatureBytes = 64;

function packetMessage(transcript: Uint8Array, nN: Uint8Array, nA: Uint8Array, vkA: Uint8Array, sealed: Uint8Array) {
  return labelled('kyidentity/keyring-transfer/3/packet', transcript, nN, nA, vkA, sealed);
}

function sameBytes(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

/** The new browser's pinned request. Only the X-Wing seed and n_N are secret. */
export type RequesterTransfer = {
  id: string;
  recipient_key: string;
  commit: string;
  transcript: Uint8Array;
  nN: Uint8Array<ArrayBuffer>;
  privateKey: Uint8Array<ArrayBuffer>;
  nA?: Uint8Array<ArrayBuffer>;
  vkA?: Uint8Array<ArrayBuffer>;
};

export async function newTransferRequest(context: RingContext): Promise<RequesterTransfer> {
  const id = crypto.randomUUID();
  const { point, privateKey } = await newHandoffPair();
  const nN = newKeyringSecret();
  const transcript = transferTranscript(context, id, point);
  return { id, recipient_key: point, commit: await transferCommit(transcript, nN), transcript, nN, privateKey };
}

/** Pins the first n_A and vk_A together. A different either later ends the request. */
export function pinApproverNonce(pending: RequesterTransfer, nA: string, vkA: string) {
  const nonce = decodeKeyringBytes(nA, transferNonceBytes);
  const key = decodeKeyringBytes(vkA, transferNonceBytes);
  if (pending.nA && !sameBytes(pending.nA, nonce) || pending.vkA && !sameBytes(pending.vkA, key)) throw new TransferTampered();
  pending.nA ??= nonce;
  pending.vkA ??= key;
}

export function requesterSAS(pending: RequesterTransfer) {
  if (!pending.nA || !pending.vkA) throw new TransferTampered();
  return transferSAS(pending.transcript, pending.nN, pending.nA, pending.vkA);
}

/**
 * Opens the approved root only after its signature verifies under the pinned vk_A.
 * Anything else, including a packet sealed by someone other than the approver, ends
 * the request.
 */
export async function openTransfer(pending: RequesterTransfer, response: { sender_key: string; sealed: string; signature: string }) {
  if (!pending.nA || !pending.vkA) throw new TransferTampered();
  if (response.sender_key !== xwingMarker) throw new Error('Unsupported transfer format. Reload both browsers.');
  let sealed: Uint8Array<ArrayBuffer>, signature: Uint8Array<ArrayBuffer>;
  try {
    sealed = decodeKeyringBytes(response.sealed, xwingPacketBytes);
    signature = decodeKeyringBytes(response.signature, transferSignatureBytes);
  } catch {
    throw new TransferTampered();
  }
  const key = await crypto.subtle.importKey('raw', pending.vkA, signing, false, ['verify']);
  const message = packetMessage(pending.transcript, pending.nN, pending.nA, pending.vkA, sealed);
  if (!await crypto.subtle.verify(signing, key, signature, message)) throw new TransferTampered();
  const info = transferInfo(pending.transcript, pending.nN, pending.nA, pending.vkA);
  try {
    return await openXwing(pending.privateKey, info, pending.transcript, sealed);
  } finally {
    info.fill(0);
  }
}

/** The trusted browser's pinned view of one listed request, and its own nonce. */
export type ApproverTransfer = {
  id: string;
  recipient_key: string;
  commit: string;
  transcript: Uint8Array;
  nA: Uint8Array<ArrayBuffer>;
  nN?: Uint8Array<ArrayBuffer>;
  // This transfer's packet-signing pair: made before n_A is sent, dropped after sealing.
  vkA?: Uint8Array<ArrayBuffer>;
  signingKey?: CryptoKey;
};

/** Pins (id, recipient_key, commit, T) from the chosen list entry and makes n_A. */
export function pinListedTransfer(context: RingContext, entry: { id: string; recipient_key: string; commit: string }): ApproverTransfer {
  if (!isKeyringID(entry.id)) throw new TransferTampered();
  decodeKeyringBytes(entry.recipient_key, xwingPublicKeyBytes);
  decodeKeyringBytes(entry.commit, 32);
  return {
    id: entry.id, recipient_key: entry.recipient_key, commit: entry.commit,
    transcript: transferTranscript(context, entry.id, entry.recipient_key), nA: newKeyringSecret(),
  };
}

/** Accepts n_N only if it opens the pinned commitment, once. */
export async function acceptReveal(approval: ApproverTransfer, nN: string) {
  const bytes = decodeKeyringBytes(nN, transferNonceBytes);
  if (await transferCommit(approval.transcript, bytes) !== approval.commit) throw new TransferTampered();
  if (approval.nN && !sameBytes(approval.nN, bytes)) throw new TransferTampered();
  approval.nN ??= bytes;
}

/** Makes this transfer's signing pair and returns what the nonce PUT sends. */
export async function approverNonce(approval: ApproverTransfer) {
  if (!approval.signingKey) {
    const pair = await crypto.subtle.generateKey(signing, false, ['sign', 'verify']) as CryptoKeyPair;
    approval.signingKey = pair.privateKey;
    approval.vkA = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  }
  return { n_a: encodeKeyringBytes(approval.nA), vk_a: encodeKeyringBytes(approval.vkA!) };
}

export function approverSAS(approval: ApproverTransfer) {
  if (!approval.nN || !approval.vkA) throw new TransferTampered();
  return transferSAS(approval.transcript, approval.nN, approval.nA, approval.vkA);
}

/** Seals and signs the SRK only to pinned values, after the user approved a matching number. */
export async function sealTransfer(approval: ApproverTransfer, root: Uint8Array<ArrayBuffer>) {
  const { nN, vkA, signingKey } = approval;
  if (!nN || !vkA || !signingKey) throw new TransferTampered();
  const info = transferInfo(approval.transcript, nN, approval.nA, vkA);
  try {
    const recipient = decodeKeyringBytes(approval.recipient_key, xwingPublicKeyBytes);
    const sealed = await sealXwing(recipient, info, approval.transcript, root);
    const signature = new Uint8Array(await crypto.subtle.sign(signing, signingKey, packetMessage(approval.transcript, nN, approval.nA, vkA, sealed)));
    return { sender_key: xwingMarker, sealed: encodeKeyringBytes(sealed), signature: encodeKeyringBytes(signature) };
  } finally {
    info.fill(0);
    approval.signingKey = undefined; // one packet per key
  }
}

export function wipeTransfer(transfer: {
  nN?: Uint8Array; nA?: Uint8Array; vkA?: Uint8Array; privateKey?: Uint8Array; signingKey?: CryptoKey;
} | null | undefined) {
  transfer?.nN?.fill(0);
  transfer?.nA?.fill(0);
  transfer?.vkA?.fill(0);
  transfer?.privateKey?.fill(0);
  if (transfer) transfer.signingKey = undefined;
}

export type HandoffBinding = {
  context: RingContext;
  client: string;
  version: number;
  code: string;
  redirect_uri: string;
  recipient_key: string;
  nonce: string;
};

export type HandoffPayload = {
  sender_key: string;
  sealed: string;
};

// New recipients always request PQ; only an explicitly supplied 65-byte P-256
// recipient selects the unchanged legacy format. Never retry PQ as classical.
export async function newHandoffPair() {
  const pair = await newXwingPair();
  return { point: encodeKeyringBytes(pair.publicKey), privateKey: pair.privateKey };
}

export function handoffKeyLength(key: string): 65 | 1216 {
  const length = key.length === 87 ? 65 : xwingPublicKeyBytes;
  decodeKeyringBytes(key, length);
  return length;
}

function handoffAAD(binding: HandoffBinding) {
  if (typeof binding.nonce !== 'string') throw new Error('Missing handoff nonce binding.');
  return aad(binding.context, 'handoff-xwing/2', binding.client, binding.version,
    binding.code, binding.redirect_uri, binding.recipient_key, binding.nonce);
}

function handoffInfo(publicAAD: Uint8Array) {
  const label = utf8.encode('kyidentity/keyring-handoff/2\0');
  const info = new Uint8Array(label.length + publicAAD.length);
  info.set(label);
  info.set(publicAAD, label.length);
  return info;
}

export async function sealHandoffKey(binding: HandoffBinding, appKey: Uint8Array<ArrayBuffer>): Promise<HandoffPayload> {
  if (handoffKeyLength(binding.recipient_key) === xwingPublicKeyBytes) {
    const publicAAD = handoffAAD(binding);
    const sealed = await sealXwing(decodeKeyringBytes(binding.recipient_key, xwingPublicKeyBytes),
      handoffInfo(publicAAD), publicAAD, appKey);
    return { sender_key: xwingMarker, sealed: encodeKeyringBytes(sealed) };
  }
  const sender = await transferPair();
  const material = await transferMaterial(sender.privateKey, binding.recipient_key);
  const info = aad(binding.context, 'handoff', binding.client, binding.version,
    binding.code, binding.redirect_uri, binding.recipient_key, sender.point);
  return { sender_key: sender.point, sealed: await seal(material, appKey, info) };
}

export async function openHandoffKey(binding: HandoffBinding, recipientPrivateKey: CryptoKey | Uint8Array<ArrayBuffer>, response: HandoffPayload) {
  if (handoffKeyLength(binding.recipient_key) === xwingPublicKeyBytes) {
    if (!(recipientPrivateKey instanceof Uint8Array) || response.sender_key !== xwingMarker) {
      throw new Error('Invalid X-Wing handoff.');
    }
    const publicAAD = handoffAAD(binding);
    return openXwing(recipientPrivateKey, handoffInfo(publicAAD), publicAAD, decodeKeyringBytes(response.sealed, xwingPacketBytes));
  }
  if (recipientPrivateKey instanceof Uint8Array || response.sender_key === xwingMarker) throw new Error('Invalid legacy handoff.');
  const material = await transferMaterial(recipientPrivateKey, response.sender_key);
  const info = aad(binding.context, 'handoff', binding.client, binding.version,
    binding.code, binding.redirect_uri, binding.recipient_key, response.sender_key);
  return open(material, response.sealed, info);
}

function validatedRedirectTarget(redirectURI: string): URL {
  const target = new URL(redirectURI);
  if (target.protocol !== 'https:' && target.protocol !== 'http:') {
    throw new Error('Invalid application redirect URI.');
  }
  return target;
}

export function buildHandoffRedirectURL(
  redirectURI: string,
  code: string,
  state: string,
  handoff?: HandoffPayload & { key_version: number; keyring_version: string },
): string {
  const target = validatedRedirectTarget(redirectURI);
  target.searchParams.set('code', code);
  if (state) target.searchParams.set('state', state);
  if (handoff) {
    target.hash = new URLSearchParams({
      kh: handoff.sealed,
      kh_pk: handoff.sender_key,
      kh_kv: String(handoff.key_version),
      kh_rv: handoff.keyring_version,
    }).toString();
  } else {
    target.hash = '';
  }
  return target.toString();
}

export function buildHandoffErrorURL(redirectURI: string, state: string, error: string, description: string): string {
  const target = validatedRedirectTarget(redirectURI);
  for (const stale of ['code', 'state', 'error_description', 'error_uri']) target.searchParams.delete(stale);
  target.searchParams.set('error', error);
  if (description) target.searchParams.set('error_description', description);
  if (state) target.searchParams.set('state', state);
  target.hash = '';
  return target.toString();
}

