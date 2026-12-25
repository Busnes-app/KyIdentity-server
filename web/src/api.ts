import type { DirectoryPage } from './types';
import { POW_HEADER } from './pow';

let csrfTokenCache: string | null = null;

/** A JSON value, which is all a response body is known to be before it is checked. */
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Narrows a caught value. `catch` binds `unknown`, and not everything thrown is an Error. */
export function errorMessage(err: unknown, fallback = 'Something went wrong'): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err) return err;
  return fallback;
}

function stringField(source: Record<string, unknown>, key: string): string | undefined {
  const value = source[key];
  return typeof value === 'string' && value ? value : undefined;
}

export async function fetchCSRF(forceRefresh = false): Promise<string> {
  if (forceRefresh) csrfTokenCache = null;
  if (csrfTokenCache) return csrfTokenCache;
  const res = await fetch('/api/auth/csrf');
  if (!res.ok) throw new Error('Failed to obtain CSRF token');
  const body: unknown = await res.json();
  const token = isRecord(body) ? stringField(body, 'csrfToken') : undefined;
  if (!token) throw new Error('CSRF endpoint returned no token');
  csrfTokenCache = token;
  return token;
}

let staffOrg = '';

/**
 * The org a staff member works in (multi-tenant): sent as X-Ky-Org on every admin call.
 * The server binds org routes to it only after proving the caller is staff, and ignores it
 * in a single-tenant install.
 */
export function setStaffOrg(id: string): void {
  staffOrg = id;
}

export function getStaffOrg(): string {
  return staffOrg;
}

export interface ApiOptions extends RequestInit {
  /** Step-up grant authorizing an account-security change. */
  stepUpToken?: string;
  /** The route's proof of work (PoWSession.take, pow.ts); called again once on 428 pow_required. */
  proof?: () => Promise<string | null>;
}

/**
 * Performs a request and returns the parsed body as `unknown`.
 *
 * The body is whatever the server sent; declaring it to be a caller-chosen `T` is a claim
 * about the wire that nothing has checked. Callers pass the result through a parser
 * (`parseJson` or their own) so a changed or errored response fails at the boundary instead
 * of surfacing as an undefined field somewhere in a login or admin screen.
 */
export async function apiRequest(path: string, options: ApiOptions = {}): Promise<unknown> {
  const { stepUpToken, proof: takeProof, ...init } = options;
  let proof = takeProof ? await takeProof() : null;
  const selectedOrg = staffOrg; // Keep CSRF waits and retries bound to the original selection.
  const method = init.method || 'GET';
  const isMutating = method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';

  const send = async (refreshCSRF = false) => {
    const headers = new Headers(init.headers || {});
    if (!headers.has('Content-Type') && init.body && typeof init.body === 'string') {
      headers.set('Content-Type', 'application/json');
    }
    if (isMutating) {
      headers.set('X-CSRF-Token', await fetchCSRF(refreshCSRF));
    }
    if (stepUpToken) {
      headers.set('X-KyIdentity-StepUp', stepUpToken);
    }
    if (proof) {
      headers.set(POW_HEADER, proof);
    }
    if (selectedOrg && path.startsWith('/api/admin/')) {
      headers.set('X-Ky-Org', selectedOrg);
    }
    return fetch(path, { ...init, headers, credentials: 'same-origin' });
  };

  let res = await send(false);

  let data = parseBody(await res.text());

  if (isMutating && res.status === 403 && isRecord(data) && data.error === 'invalid_csrf') {
    res = await send(true);
    data = parseBody(await res.text());
  }

  // A proof that expired while the user waited, or was already spent: solve a fresh one once.
  if (takeProof && res.status === 428 && isRecord(data) && data.error === 'pow_required') {
    proof = await takeProof();
    res = await send(false);
    data = parseBody(await res.text());
  }

  if (res.status !== 401 || !path.startsWith('/api/auth/opaque/login')) announceSession(res.status, data);
  if (!res.ok) {
    throw new ApiError(res.status, data);
  }

  return data;
}

/** Tells the app when a refusal is about this browser's session, not about the request. */
export function announceSession(status: number, data: unknown): void {
  const code = isRecord(data) ? data.error : undefined;
  // invalid_credentials is a wrong password (sign-in, step-up, current password), never an
  // ended session: the form that sent it shows the error.
  if (status === 401 && code !== 'invalid_credentials') window.dispatchEvent(new CustomEvent('kyidentity:unauthorized'));
  if (status === 403 && code === 'enrollment_required') window.dispatchEvent(new CustomEvent('kyidentity:enrollment-required'));
  if (status === 403 && code === 'password_change_required') window.dispatchEvent(new CustomEvent('kyidentity:password-change-required'));
}

function parseBody(text: string): unknown {
  if (!text) return {};
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return { raw: text };
  }
}

/**
 * Ends the server session. True once the server has ended it, or had already (401); false
 * when it may still be live (network failure, server error), so the caller must not show
 * a signed-out screen over a cookie that still signs this browser in.
 */
export async function logout(): Promise<boolean> {
  try {
    await apiRequest('/api/auth/logout', { method: 'POST' });
    return true;
  } catch (err) {
    return err instanceof ApiError && err.status === 401;
  }
}

/** Downloads a file route that needs a step-up grant (an export), as filename. */
export async function apiDownload(path: string, filename: string, stepUpToken: string): Promise<void> {
  const headers = new Headers({ 'X-KyIdentity-StepUp': stepUpToken });
  if (staffOrg && path.startsWith('/api/admin/')) headers.set('X-Ky-Org', staffOrg);
  const res = await fetch(path, { headers, credentials: 'same-origin' });
  if (!res.ok) throw new ApiError(res.status, parseBody(await res.text()));
  const url = URL.createObjectURL(await res.blob());
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/** An error carrying the server's status and machine-readable code. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;

  constructor(status: number, body: unknown) {
    const record = isRecord(body) ? body : {};
    super(
      stringField(record, 'error_description') ??
        stringField(record, 'error') ??
        `HTTP ${status}`
    );
    this.name = 'ApiError';
    this.status = status;
    this.code = stringField(record, 'error');
  }
}

/**
 * Whether a failed session check means this browser is signed out. Only a 401 does: a 503
 * (the server could not look the session up) or a network failure says nothing about the
 * cookie, and a sign-in screen over a live session hands the account to the next person.
 */
export function isSignedOut(err: unknown): boolean {
  return err instanceof ApiError && err.status === 401;
}

/** True when the server is asking for a fresh re-authentication before this change. */
export function isStepUpRequired(err: unknown): boolean {
  return err instanceof ApiError && err.code === 'step_up_required';
}

/**
 * Applies a parser to a response, turning a shape mismatch into a clear failure at the call
 * site rather than an undefined field three components away.
 */
export async function apiJson<T>(
  path: string,
  parse: (value: unknown) => T,
  options: ApiOptions = {}
): Promise<T> {
  const body = await apiRequest(path, options);
  try {
    return parse(body);
  } catch (err) {
    throw new Error(`${path}: ${errorMessage(err, 'unexpected response shape')}`);
  }
}

/** Every item of a paged list, 100 at a time, for a picker that must offer all of it. */
export async function apiAllPages<T>(path: string, parse: (value: unknown) => DirectoryPage<T>): Promise<T[]> {
  const items: T[] = [];
  for (;;) {
    const page = await apiJson(`${path}?limit=100&offset=${items.length}`, parse);
    items.push(...page.items);
    if (page.items.length === 0 || items.length >= page.total) return items;
  }
}
