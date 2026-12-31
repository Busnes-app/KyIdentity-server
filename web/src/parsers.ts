/**
 * Parsers for every API response the UI consumes.
 *
 * These exist because an identity UI's failure paths have to be deterministic. A response
 * that changed shape, or an error body arriving where a success body was expected, must fail
 * here with a legible message rather than reaching a component that dereferences a field the
 * server never sent.
 */
import { isRecord } from './api';
import type { AccountLink, DeletedUser, MemberApp, AppRole, AppRolePrincipal, MailSettings, Offboarding, SCIMConnector, SCIMToken, Access, Delegations, AccessRequest, Alert, AlertSettings, AttestationSettings, SessionLimits, RateLimitNetworks, OwnAccessRequests, AccessExplanation, ProxyApp, SuiteGroupSettings, WorkstationApp, WorkstationApps, DeviceCodeView } from './types';
import type {
  AppRecord, AppAccessPage, AppAccessGroup, AppAuthenticationPolicy, EnrollmentStatus, EnrollmentPolicy, EnrollmentPreview,
  DirectoryGroup,
  DirectoryPage,
  GroupUser,
  Application,
  Launcher,
  AuditEvent,
  AppGrant,
  BrowserSession,
  LogoutDelivery,
  SessionInventory,
  BackupDrillResult,
  BackupRunResult,
  BackupStatus,
  DepositReceipt,
  NativeDevice,
  OAuthClient,
  ActiveDirectory,
  PairedSystem,
  Passkey,
  ProvisioningRow,
  ProvisioningEvent,
  ReconcileJob,
  DriftReport,
  DriftEntry,
  User,
} from './types';
import type { BeginLogin, BeginRegistration } from './webauthn';
import { names } from './brand';
import { RECOVERY_STATES } from './types';

function fail(what: string): never {
  throw new Error(`expected ${what}`);
}

function obj(value: unknown, what: string): Record<string, unknown> {
  return isRecord(value) ? value : fail(what);
}

function str(source: Record<string, unknown>, key: string): string {
  const v = source[key];
  return typeof v === 'string' ? v : fail(`string field "${key}"`);
}

function optStr(source: Record<string, unknown>, key: string): string | undefined {
  const v = source[key];
  return typeof v === 'string' ? v : undefined;
}

function bool(source: Record<string, unknown>, key: string): boolean {
  return source[key] === true;
}

/**
 * Reads a field that must be one of a fixed set of values.
 *
 * Folding an unrecognised value into a default is how a boundary check becomes a boundary
 * fiction: a server that grows a `locked` or `pending` status, or an error body arriving
 * where a user was expected, would be rendered as a healthy active account. An identity UI
 * has to refuse to guess what a security state means.
 */
function oneOf<T extends string>(
  source: Record<string, unknown>,
  key: string,
  allowed: readonly T[],
): T {
  const v = source[key];
  return allowed.includes(v as T) ? (v as T) : fail(`field "${key}" to be one of ${allowed.join(', ')}`);
}

function arr(value: unknown, what: string): unknown[] {
  return Array.isArray(value) ? value : fail(what);
}

function strArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === 'string');
}

function jsonStringArray(source: Record<string, unknown>, key: string): string[] {
  const encoded = str(source, key);
  let decoded: unknown;
  try {
    decoded = JSON.parse(encoded);
  } catch {
    return fail(`field "${key}" to contain a JSON string array`);
  }
  return arr(decoded, `field "${key}" to contain a JSON array`).map((item) =>
    typeof item === 'string' ? item : fail(`field "${key}" to contain only strings`),
  );
}

/** Reads an array that the server may omit entirely when empty. */
function list<T>(value: unknown, parse: (item: unknown) => T): T[] {
  if (value === null || value === undefined) return [];
  return arr(value, 'an array').map(parse);
}

export function parseAccess(value: unknown): Access {
  const o = obj(value, 'an access object');
  return { admin: requiredBool(o, 'admin'), helpdesk: requiredBool(o, 'helpdesk'), auditor: requiredBool(o, 'auditor'), appOwner: strArray(o.appOwner) };
}

export function parseDelegations(value: unknown): Delegations {
  const o = obj(value, 'a delegations response');
  const d = obj(o.delegations, 'a delegations object');
  return { helpdesk: requiredBool(d, 'helpdesk'), auditor: requiredBool(d, 'auditor'), appOwner: strArray(d.appOwner) };
}

export function parseUser(value: unknown): User {
  const o = obj(value, 'a user object');
  return {
    access: o.access === undefined ? undefined : parseAccess(o.access),
    endsAt: optStr(o, 'endsAt'),
    enrollment: o.enrollment === undefined ? undefined : parseEnrollmentStatus(o.enrollment),
    id: str(o, 'id'),
    username: str(o, 'username'),
    displayName: optStr(o, 'displayName') ?? str(o, 'username'),
    email: optStr(o, 'email') ?? '',
    role: oneOf(o, 'role', ['admin', 'user'] as const),
    status: oneOf(o, 'status', ['active', 'disabled'] as const),
    pending: o.pending === true,
    emailVerifiedAt: optStr(o, 'emailVerifiedAt'),
    emailUnsettled: o.emailUnsettled === true,
    sourceConnectorId: optStr(o, 'sourceConnectorId'),
    externalId: optStr(o, 'externalId'),
    locallyDisabled: o.locallyDisabled === true,
    mfaMethods: strArray(o.mfaMethods),
    createdAt: optStr(o, 'createdAt'),
    recoveryCodesNeedRegeneration: o.recoveryCodesNeedRegeneration === true,
    // An unknown state from a newer server shows nothing rather than a wrong notice.
    recoveryReadiness: RECOVERY_STATES.find((s) => s === o.recoveryReadiness),
    passwordChangeRequired: o.passwordChangeRequired === true,
    mailboxAddress: optStr(o, 'mailboxAddress'),
    securityNotice: optStr(o, 'securityNotice'),
  };
}

export function parseUsers(value: unknown): User[] {
  const o = obj(value, 'a users response');
  return list(o.users, parseUser);
}

/** The users list; a hosted customer org's also names the domains its mailbox addresses may use
 *  (mailboxDomains) and the apps a new member may open (memberApps; memberAppsUnavailable when the server cannot tell). */
export function parseUserDirectory(value: unknown): { users: User[]; mailboxDomains?: string[]; memberApps?: MemberApp[]; memberAppsUnavailable: boolean; staffNamesToChange?: string[] } {
  const o = obj(value, 'a users response');
  return {
    users: list(o.users, parseUser),
    mailboxDomains: o.mailboxDomains === undefined ? undefined : strArray(o.mailboxDomains),
    memberApps: o.memberApps === undefined ? undefined : list(o.memberApps, (v) => {
      const a = obj(v, 'an app');
      return { id: str(a, 'id'), name: optStr(a, 'name') ?? '', everyone: bool(a, 'everyone') };
    }),
    memberAppsUnavailable: o.memberAppsUnavailable === true,
    staffNamesToChange: o.staffNamesToChange === undefined ? undefined : strArray(o.staffNamesToChange),
  };
}

/** /api/admin/deleted-users: the accounts that can still be restored, and whether the apps erase their data at the end. */
export function parseDeletedUsers(value: unknown): { users: DeletedUser[]; appsErase: boolean } {
  const o = obj(value, 'a deleted users response');
  return {
    users: list(o.users, (v) => {
      const u = obj(v, 'a deleted user');
      return { id: str(u, 'id'), username: str(u, 'username'), displayName: optStr(u, 'displayName') ?? '', email: optStr(u, 'email') ?? '', role: u.role === 'admin' ? 'admin' : 'user', eraseAfter: str(u, 'eraseAfter') };
    }),
    appsErase: o.appsErase === true,
  };
}

/** /api/auth/me returns the user either bare or wrapped. */
export function parseMe(value: unknown): User {
  const o = obj(value, 'an auth response');
  const user = isRecord(o.user) ? o.user : o;
  return { ...parseUser(user), keyringEligible: user.keyringEligible === undefined ? undefined : user.keyringEligible === true, customDomains: user.customDomains === true, alertsUnmailed: user.alertsUnmailed === true, version: optStr(o, 'version') };
}

export function parseDevice(value: unknown): NativeDevice {
  const o = obj(value, 'a device object');
  return {
    id: str(o, 'id'),
    userId: optStr(o, 'userId') ?? '',
    deviceName: optStr(o, 'deviceName') ?? 'Unnamed device',
    deviceIdentifier: optStr(o, 'deviceIdentifier') ?? '',
    platform: optStr(o, 'platform'),
    pushToken: optStr(o, 'pushToken'),
    isMfaApprover: bool(o, 'isMfaApprover'),
    canSignOn: bool(o, 'canSignOn'),
    // Display-only: an unrecognised grade reads as unattested, never as trusted.
    attestedLevel: o.attestedLevel === 'tee' || o.attestedLevel === 'strongbox' || o.attestedLevel === 'appattest' ? o.attestedLevel : 'none',
    bootState: optStr(o, 'bootState') ?? 'unknown',
    lastSeenAt: optStr(o, 'lastSeenAt'),
    createdAt: optStr(o, 'createdAt') ?? '',
  };
}

export function parseDevices(value: unknown): NativeDevice[] {
  const o = obj(value, 'a devices response');
  return list(o.devices, parseDevice);
}

function parseBrowserSession(value: unknown): BrowserSession {
  const o = obj(value, 'a session');
  return {
    id: str(o, 'id'),
    current: bool(o, 'current'),
    ipAddress: optStr(o, 'ipAddress') ?? '',
    userAgent: optStr(o, 'userAgent') ?? '',
    factorMethod: optStr(o, 'factorMethod') ?? '',
    createdAt: str(o, 'createdAt'),
    lastActiveAt: str(o, 'lastActiveAt'),
    expiresAt: str(o, 'expiresAt'),
    workstationApp: optStr(o, 'workstationApp') || undefined,
  };
}

function parseAppGrant(value: unknown): AppGrant {
  const o = obj(value, 'an app grant');
  return {
    clientId: str(o, 'clientId'),
    clientName: optStr(o, 'clientName') ?? str(o, 'clientId'),
    tokens: typeof o.tokens === 'number' ? o.tokens : 0,
    issuedAt: str(o, 'issuedAt'),
    expiresAt: str(o, 'expiresAt'),
  };
}

function parseLogoutDelivery(value: unknown): LogoutDelivery {
  const o = obj(value, 'a logout delivery');
  return {
    id: str(o, 'id'),
    clientId: str(o, 'clientId'),
    clientName: optStr(o, 'clientName') ?? str(o, 'clientId'),
    status: oneOf(o, 'status', ['queued', 'delivered', 'failed'] as const),
    waiting: o.waiting === true,
    attempts: typeof o.attempts === 'number' ? o.attempts : 0,
    lastError: optStr(o, 'lastError') ?? '',
    nextAttemptAt: optStr(o, 'nextAttemptAt') ?? '',
    updatedAt: optStr(o, 'updatedAt') ?? '',
  };
}

export function parseSessionInventory(value: unknown): SessionInventory {
  const o = obj(value, 'a session inventory');
  return {
    sessions: list(o.sessions, parseBrowserSession),
    apps: list(o.apps, parseAppGrant),
    logouts: list(o.logouts, parseLogoutDelivery),
  };
}

export interface PairingToken {
  pairingToken: string;
  pinCode: string;
  qrPayload: string;
  expiresAt: number;
}

export function parsePairingToken(value: unknown): PairingToken {
  const o = obj(value, 'a pairing token response');
  const expiresAt = Date.parse(str(o, 'expiresAt'));
  if (!Number.isFinite(expiresAt)) return fail('a valid pairing expiry timestamp');
  return {
    pairingToken: str(o, 'pairingToken'),
    pinCode: optStr(o, 'pinCode') ?? '',
    qrPayload: optStr(o, 'qrPayload') ?? '',
    expiresAt,
  };
}

export interface TOTPSetup {
  secret: string;
  uri: string;
}

export function parseTOTPSetup(value: unknown): TOTPSetup {
  const o = obj(value, 'a TOTP setup response');
  return { secret: str(o, 'secret'), uri: str(o, 'uri') };
}

export function parseRecoveryCodes(value: unknown): string[] {
  const o = obj(value, 'a recovery codes response');
  const codes = strArray(o.recoveryCodes);
  return codes.length > 0 ? codes : fail('a non-empty recoveryCodes array');
}

export function parsePasskey(value: unknown): Passkey {
  const o = obj(value, 'a passkey object');
  return {
    id: str(o, 'id'),
    name: str(o, 'name'),
    backupEligible: bool(o, 'backupEligible'),
    backupState: bool(o, 'backupState'),
    lastUsedAt: optStr(o, 'lastUsedAt'),
    createdAt: optStr(o, 'createdAt') ?? '',
  };
}

/** /api/user/passkeys answers with a bare array, not an object wrapping one. */
export function parsePasskeys(value: unknown): Passkey[] {
  return list(value, parsePasskey);
}

export function parseBeginRegistration(value: unknown): BeginRegistration {
  const o = obj(value, 'a passkey registration begin response');
  return {
    challenge: str(o, 'challenge'),
    rpId: str(o, 'rpId'),
    rpName: str(o, 'rpName'),
    userHandle: str(o, 'userHandle'),
    username: str(o, 'username'),
    excludeCredentials: strArray(o.excludeCredentials),
    ...(o.signIn === true ? { signIn: true } : {}),
  };
}

export function parseBeginLogin(value: unknown): BeginLogin {
  const o = obj(value, 'a passkey login begin response');
  return {
    challenge: str(o, 'challenge'),
    rpId: str(o, 'rpId'),
    allowCredentials: strArray(o.allowCredentials),
  };
}

/** True only when the server confirms success; anything else must not be read as one. */
export function parseSuccess(value: unknown): true {
  const o = obj(value, 'a success response');
  return bool(o, 'success') ? true : fail('field "success" to be true');
}

export function parseResyncCounts(value: unknown) {
  parseSuccess(value);
  const o = obj(value, 'the counts of a resync');
  return { active: directoryCount(o, 'active'), inactive: directoryCount(o, 'inactive'), deleted: directoryCount(o, 'deleted'), erased: directoryCount(o, 'erased') };
}

export interface StepUpGrant {
  stepUpToken: string;
  expiresAt: string;
}

export function parseStepUpGrant(value: unknown): StepUpGrant {
  const o = obj(value, 'a step-up response');
  return { stepUpToken: str(o, 'stepUpToken'), expiresAt: optStr(o, 'expiresAt') ?? '' };
}

export function parseApplications(value: unknown): Application[] {
  const o = obj(value, 'an applications response');
  return list(o.applications, (item) => {
    const a = obj(item, 'an application object');
    const source = optStr(a, 'source');
    const id = str(a, 'id');
    return {
      id,
      // The admin card list carries no key; every card there is a custom link.
      key: optStr(a, 'key') ?? `custom:${id}`,
      source: source === 'client' || source === 'custom' ? source : undefined,
      name: str(a, 'name'),
      url: optStr(a, 'url') ?? '',
      iconName: optStr(a, 'iconName') ?? '',
      description: optStr(a, 'description'),
      sortOrder: typeof a.sortOrder === 'number' ? a.sortOrder : undefined,
      enabled: a.enabled !== false,
      ...(a.portal === true ? { portal: true } : {}),
    };
  });
}

export function parseLauncher(value: unknown): Launcher {
  const o = obj(value, 'a launcher response');
  const p = o.preferences;
  if (p === null || p === undefined) return { applications: parseApplications(value), preferences: null };
  const prefs = obj(p, 'launcher preferences');
  return {
    applications: parseApplications(value),
    preferences: {
      layout: oneOf(prefs, 'layout', ['tiles', 'dock'] as const),
      groups: list(prefs.groups, (g) => {
        const group = obj(g, 'a launcher group');
        return { name: str(group, 'name'), apps: strArray(group.apps) };
      }),
      hidden: strArray(prefs.hidden),
    },
  };
}

export function parsePairedSystems(value: unknown): PairedSystem[] {
  const o = obj(value, 'a systems response');
  return list(o.systems, (item) => {
    const s = obj(item, 'a paired system object');
    return {
      id: str(s, 'id'),
      name: str(s, 'name'),
      systemType: optStr(s, 'systemType') ?? 'custom',
      description: optStr(s, 'description'),
      iconUrl: optStr(s, 'iconUrl'),
      callbackUrl: optStr(s, 'callbackUrl') ?? '',
      status: oneOf(s, 'status', ['active', 'failing', 'disabled'] as const),
      lastSyncedAt: optStr(s, 'lastSyncedAt'),
      createdAt: optStr(s, 'createdAt') ?? '',
      groupsEnabled: bool(s, 'groupsEnabled'),
      provisioningHold: bool(s, 'provisioningHold'),
      reconcileHours: s.reconcileHours === undefined ? 0 : directoryCount(s, 'reconcileHours'),
      waiting: s.waiting === undefined ? undefined : directoryCount(s, 'waiting'),
      refused: s.refused === undefined ? undefined : directoryCount(s, 'refused'),
    };
  });
}

export interface CreatedSystem {
  system: PairedSystem;
  bearerToken: string;
}

export function parseCreatedSystem(value: unknown): CreatedSystem {
  const o = obj(value, 'a created system response');
  return {
    system: parsePairedSystems({ systems: [o.system] })[0],
    bearerToken: optStr(o, 'bearerToken') ?? '',
  };
}

export function parseActiveDirectory(value: unknown): ActiveDirectory {
  const o = obj(value, 'an Active Directory response');
  const s = obj(o.settings, 'Active Directory settings');
  return {
    ldapsUrl: str(o, 'ldapsUrl'),
    entrySigningKey: str(o, 'entrySigningKey'),
    settings: {
      systemId: str(s, 'systemId'), bindDn: str(s, 'bindDn'), baseDn: str(s, 'baseDn'), caPem: str(s, 'caPem'),
      agentPublicKey: str(s, 'agentPublicKey'), agentTokenSet: requiredBool(s, 'agentTokenSet'), passwordTtlMinutes: directoryCount(s, 'passwordTtlMinutes'),
    },
    passwords: list(o.passwords, (item) => {
      const p = obj(item, 'a directory password status');
      return {
        userId: str(p, 'userId'), username: str(p, 'username'), displayName: str(p, 'displayName'),
        state: oneOf(p, 'state', ['current', 'locked', 'pending', 'stale', 'rejected', 'missing'] as const),
        lastError: optStr(p, 'lastError'), deliveredAt: optStr(p, 'deliveredAt'), expiresAt: optStr(p, 'expiresAt'),
      };
    }),
  };
}

export function parseAgentToken(value: unknown): string {
  const t = str(obj(value, 'an agent token response'), 'agentToken');
  return t.startsWith('kyad_') ? t : fail('an agent token');
}

export function parseOAuthClients(value: unknown): OAuthClient[] {
  const o = obj(value, 'a clients response');
  return list(o.clients, (item) => {
    const c = obj(item, 'a client object');
    return {
      id: str(c, 'id'),
      clientName: optStr(c, 'clientName') ?? str(c, 'id'),
      clientType: oneOf(c, 'clientType', ['confidential', 'public'] as const),
      redirectUris: jsonStringArray(c, 'redirectUrisJson'),
      allowedScopes: jsonStringArray(c, 'allowedScopesJson'),
      postLogoutRedirectUris: typeof c.postLogoutRedirectUrisJson === 'string' ? jsonStringArray(c, 'postLogoutRedirectUrisJson') : [],
      backchannelLogoutUri: optStr(c, 'backchannelLogoutUri') || undefined,
      launchUrl: optStr(c, 'launchUrl'),
      launcherName: optStr(c, 'launcherName') ?? '',
      launcherAudience: c.launcherAudience === undefined ? '' : oneOf(c, 'launcherAudience', ['', 'everyone', 'admins'] as const),
      enabled: c.enabled !== false,
      createdAt: optStr(c, 'createdAt') ?? '',
    };
  });
}

export function parseOIDCIssuer(value: unknown): string {
  return str(obj(value, 'OIDC discovery metadata'), 'issuer').replace(/\/$/, '');
}

export function parseCreatedClientSecret(value: unknown): string | undefined {
  const o = obj(value, 'a created client response');
  return optStr(o, 'clientSecret');
}

export interface AuditPage {
  events: AuditEvent[];
  total: number;
}

export function parseAuditPage(value: unknown): AuditPage {
  const o = obj(value, 'an audit response');
  const events = list(o.auditEvents, (item) => {
    const e = obj(item, 'an audit event');
    return {
      id: str(e, 'id'),
      actorId: optStr(e, 'actorId'),
      actorUsername: optStr(e, 'actorUsername'),
      personUsername: optStr(e, 'personUsername'),
      action: str(e, 'action'),
      targetId: optStr(e, 'targetId'),
      targetType: optStr(e, 'targetType'),
      ipAddress: optStr(e, 'ipAddress') ?? '',
      userAgent: optStr(e, 'userAgent') ?? '',
      outcome: oneOf(e, 'outcome', ['success', 'failure', 'denied'] as const),
      detailsJson: optStr(e, 'detailsJson'),
      createdAt: optStr(e, 'createdAt') ?? '',
    } satisfies AuditEvent;
  });
  return { events, total: typeof o.total === 'number' ? o.total : events.length };
}

export function parseDepositReceipt(value: unknown): DepositReceipt {
  const o = obj(value, 'a deposit receipt');
  return {
    capsuleId: str(o, 'capsule_id'),
    digest: optStr(o, 'digest') ?? '',
    sizeBytes: typeof o.size_bytes === 'number' ? o.size_bytes : 0,
    depositedAt: optStr(o, 'deposited_at') ?? '',
  };
}

function optNum(source: Record<string, unknown>, key: string): number | undefined {
  return typeof source[key] === 'number' ? (source[key] as number) : undefined;
}

export function parseBackupRun(value: unknown): BackupRunResult {
  const o = obj(value, 'a backup run result');
  const m = obj(o.manifest, 'a capsule manifest');
  return {
    capsuleId: str(m, 'capsule_id'),
    sizeBytes: optNum(o, 'size_bytes') ?? 0,
    localPath: optStr(o, 'local_path'),
    localError: optStr(o, 'local_error'),
    receipt: isRecord(o.receipt) ? parseDepositReceipt(o.receipt) : undefined,
  };
}

export function parseBackupStatus(value: unknown): BackupStatus {
  const o = obj(value, 'a backup status response');
  return {
    paired: bool(o, 'paired'),
    keyPinned: o.key_pinned === true,
    recovery_url: optStr(o, 'recovery_url'),
    recovery_key_id: optStr(o, 'recovery_key_id'),
    recovery_key_error: optStr(o, 'recovery_key_error'),
    threshold: optNum(o, 'threshold'),
    total_shares: optNum(o, 'total_shares'),
    last_deposit: isRecord(o.last_deposit) ? parseDepositReceipt(o.last_deposit) : undefined,
    intervalSec: optNum(o, 'interval_sec'),
    minIntervalSec: optNum(o, 'min_interval_sec'),
    nextRunAt: optStr(o, 'next_run_at'),
    localDir: optStr(o, 'local_dir'),
    localKeep: optNum(o, 'local_keep'),
    localCopies: Array.isArray(o.local_copies)
      ? list(o.local_copies, (item) => {
          const c = obj(item, 'a local copy');
          return { name: str(c, 'name'), sizeBytes: optNum(c, 'size_bytes') ?? 0, createdAt: optStr(c, 'created_at') ?? '' };
        })
      : [],
    localError: optStr(o, 'local_error'),
    members: Array.isArray(o.members) ? strArray(o.members) : [],
    app_name: optStr(o, 'app_name') ?? names.account,
    app_version: optStr(o, 'app_version') ?? '',
  };
}

export function parseDrillResult(value: unknown): BackupDrillResult {
  const o = obj(value, 'a drill result');
  return {
    passed: bool(o, 'passed'),
    duration_ms: typeof o.duration_ms === 'number' ? o.duration_ms : 0,
    checks: list(o.checks, (item) => {
      const c = obj(item, 'a drill check');
      return {
        name: str(c, 'name'),
        passed: bool(c, 'passed'),
        message: optStr(c, 'message') ?? '',
      };
    }),
    error_message: optStr(o, 'error_message'),
  };
}

/** Login and MFA responses share a status-plus-optional-user shape. */
/** Mirrors the server's LoginResponse, which every MFA step also answers with. */
export interface AuthStep {
  guidedSetup?: boolean;
  restartAuthorization?: boolean;
  success: boolean;
  user?: User;
  mfaRequired: boolean;
  mfaMethods: string[];
  mfaToken?: string;
  challengeId?: string;
  matchDigits?: string;
  decoyDigits: string[];
}

export function parseAuthStep(value: unknown): AuthStep {
  const o = obj(value, 'an authentication response');
  return {
    success: bool(o, 'success'),
    restartAuthorization: o.restartAuthorization === true,
    guidedSetup: o.guidedSetup === true,
    user: isRecord(o.user) ? parseUser(o.user) : undefined,
    mfaRequired: o.mfaRequired === true,
    mfaMethods: strArray(o.mfaMethods),
    mfaToken: optStr(o, 'mfaToken'),
    challengeId: optStr(o, 'challengeId'),
    matchDigits: optStr(o, 'matchDigits'),
    decoyDigits: strArray(o.decoyDigits),
  };
}

/** The push-challenge poll answers with a bare status. */
export function parsePushStatus(value: unknown): string {
  const o = obj(value, 'a push poll response');
  return str(o, 'status');
}

function directoryCount(o: Record<string, unknown>, key: string): number {
  const n = o[key];
  return typeof n === 'number' && Number.isSafeInteger(n) && n >= 0 ? n : fail(`nonnegative integer field "${key}"`);
}
function directoryMember(o: Record<string, unknown>): boolean {
  return typeof o.member === 'boolean' ? o.member : fail('boolean field "member"');
}
function directoryPage<T>(value: unknown, key: string, parse: (item: unknown) => T): DirectoryPage<T> {
  const o = obj(value, 'a directory page');
  const limit = directoryCount(o, 'limit');
  if (limit < 1 || limit > 100) fail('page limit between 1 and 100');
  const items = list(o[key], parse);
  if (items.length > limit) fail('no more items than the page limit');
  return { items, limit, total: directoryCount(o, 'total'), offset: directoryCount(o, 'offset') };
}
export function parseGroupPage(value: unknown): DirectoryPage<DirectoryGroup> {
  return directoryPage(value, 'groups', item => {
    const o = obj(item, 'a group');
    return { id: str(o, 'id'), name: str(o, 'name'), description: str(o, 'description'),
      sourceConnectorId: optStr(o, 'sourceConnectorId'), externalId: optStr(o, 'externalId'),
      memberCount: directoryCount(o, 'memberCount'), member: directoryMember(o), suite: bool(o, 'suite'),
      createdAt: str(o, 'createdAt'), updatedAt: str(o, 'updatedAt') };
  });
}
export function parseSuiteGroupSettings(value: unknown): SuiteGroupSettings {
  const o = obj(value, 'suite group settings');
  return { enabled: bool(o, 'enabled'), slug: optStr(o, 'slug'), apps: arr(o.apps, 'suite group apps').map(item => {
    const a = obj(item, 'a suite group app');
    return { id: str(a, 'id'), enabled: bool(a, 'enabled') };
  }) };
}
export function parseGroupUserPage(value: unknown): DirectoryPage<GroupUser> {
  return directoryPage(value, 'users', item => {
    const o = obj(item, 'a group user');
    return { id: str(o, 'id'), username: str(o, 'username'), displayName: str(o, 'displayName'),
      email: str(o, 'email'), status: oneOf(o, 'status', ['active', 'disabled']), member: directoryMember(o), expiresAt: optStr(o, 'expiresAt') };
  });
}

// Mirrors store.AppAuthenticationPolicy.Valid: both zero (off), or idle 5m–24h and
// lifetime 15m–7d with idle no longer than lifetime.
export const refreshBounds = { minIdle: 300, maxIdle: 86400, minLifetime: 900, maxLifetime: 604800 } as const;
export function validRefresh(idle: number, lifetime: number): boolean {
 const b = refreshBounds;
 return (idle === 0 && lifetime === 0) ||
  (idle >= b.minIdle && idle <= b.maxIdle && lifetime >= b.minLifetime && lifetime <= b.maxLifetime && idle <= lifetime);
}

export function parseAppAuthenticationPolicy(value: unknown): AppAuthenticationPolicy {
 const p = obj(value, 'an authentication policy');
 const policy = {
  mode: oneOf(p, 'mode', ['reuse', 'fresh', 'max_age']),
  primaryMaxAge: directoryCount(p, 'primaryMaxAge'),
  factor: oneOf(p, 'factor', ['password', 'mfa', 'passkey']),
  factorMaxAge: directoryCount(p, 'factorMaxAge'),
  refreshIdle: directoryCount(p, 'refreshIdle'),
  refreshLifetime: directoryCount(p, 'refreshLifetime'),
 };
 if (policy.primaryMaxAge > 2147483647 || policy.factorMaxAge > 2147483647 ||
     (policy.mode === 'max_age' ? policy.primaryMaxAge === 0 : policy.primaryMaxAge !== 0) ||
     (policy.factor === 'password' && policy.factorMaxAge !== 0)) return fail('valid authentication ages');
 if (!validRefresh(policy.refreshIdle, policy.refreshLifetime)) return fail('valid refresh token lifetimes');
 return policy;
}

export function parseAppRecord(value: unknown): AppRecord {
  const a = obj(value, 'an app record');
  const revision = directoryCount(a, 'revision');
  if (revision < 1) return fail('a positive revision');
  const record = {
    id: str(a, 'id'), revision,
    authentication: parseAppAuthenticationPolicy(a.authentication),
    authenticationRevision: directoryCount(a, 'authenticationRevision'),
    roleRevision: directoryCount(a, 'roleRevision'),
    legacyRoleClaim: requiredBool(a, 'legacyRoleClaim'),
    groupsClaim: requiredBool(a, 'groupsClaim'),
    accessMode: oneOf(a, 'accessMode', ['all_active_users', 'assigned_only']),
    enabled: requiredBool(a, 'enabled'),
    requestable: requiredBool(a, 'requestable'),
    clientId: str(a, 'clientId'), clientName: str(a, 'clientName'),
    launcherId: str(a, 'launcherId'), launcherName: str(a, 'launcherName'),
    systemId: str(a, 'systemId'), systemName: str(a, 'systemName'),
    proxyHost: optStr(a, 'proxyHost') ?? '',
  };
  if (!record.id || (!record.clientId && !record.launcherId && !record.systemId)) return fail('an app with a connection');
  return record;
}
export function parseAccessRequest(value: unknown): AccessRequest {
  const r = obj(value, 'an access request');
  return {
    id: str(r, 'id'), appId: str(r, 'appId'), appName: str(r, 'appName'), userId: str(r, 'userId'), username: str(r, 'username'),
    reason: str(r, 'reason'), durationSeconds: directoryCount(r, 'durationSeconds'),
    status: oneOf(r, 'status', ['pending', 'approved', 'denied', 'cancelled', 'expired'] as const),
    createdAt: str(r, 'createdAt'), expiresAt: str(r, 'expiresAt'),
    decidedAt: optStr(r, 'decidedAt'), decidedBy: optStr(r, 'decidedBy'), decisionNote: optStr(r, 'decisionNote'),
  };
}
export function parseOwnAccessRequests(value: unknown): OwnAccessRequests {
  const o = obj(value, 'an access requests response');
  return {
    requestable: list(o.requestable, item => { const a = obj(item, 'a requestable app'); return { appId: str(a, 'appId'), name: str(a, 'name'), pending: requiredBool(a, 'pending') }; }),
    requests: list(o.requests, parseAccessRequest),
  };
}
export function parseAccessRequestPage(value: unknown): DirectoryPage<AccessRequest> {
  return directoryPage(value, 'requests', parseAccessRequest);
}
export function parseAlert(value: unknown): Alert {
  const a = obj(value, 'an alert');
  const d = obj(a.delivery, 'an alert delivery summary');
  return {
    id: str(a, 'id'), rule: str(a, 'rule'), key: str(a, 'key'), severity: oneOf(a, 'severity', ['critical', 'warning'] as const),
    title: str(a, 'title'), summary: str(a, 'summary'), status: oneOf(a, 'status', ['open', 'acknowledged', 'resolved'] as const),
    count: directoryCount(a, 'count'), firstSeen: str(a, 'firstSeen'), lastSeen: str(a, 'lastSeen'),
    acknowledgedAt: optStr(a, 'acknowledgedAt'), acknowledgedBy: optStr(a, 'acknowledgedBy'), resolvedAt: optStr(a, 'resolvedAt'),
    delivery: { pending: directoryCount(d, 'pending'), delivered: directoryCount(d, 'delivered'), failed: directoryCount(d, 'failed'), skipped: directoryCount(d, 'skipped'), lastError: optStr(d, 'lastError') ?? '' },
  };
}
export function parseAlertPage(value: unknown): DirectoryPage<Alert> {
  return directoryPage(value, 'alerts', parseAlert);
}
export function parseAlertSettings(value: unknown): AlertSettings {
  const o = obj(value, 'alert settings');
  return {
    loginFailureThreshold: directoryCount(o, 'loginFailureThreshold'), loginFailureWindowSeconds: directoryCount(o, 'loginFailureWindowSeconds'),
    loginSprayAccounts: directoryCount(o, 'loginSprayAccounts'), loginSprayWindowSeconds: directoryCount(o, 'loginSprayWindowSeconds'),
    recipients: list(o.recipients, item => { const r = obj(item, 'an alert recipient'); return { id: str(r, 'id'), username: str(r, 'username') }; }),
  };
}
// Mirrors config.ValidSessionLimits: lifetime 1h–7d, idle 5m–24h and no longer than it.
export const sessionBounds = { minAbsolute: 3600, maxAbsolute: 604800, minIdle: 300, maxIdle: 86400 } as const;
export function validSessionLimits(l: SessionLimits): boolean {
  const b = sessionBounds;
  return l.absolute >= b.minAbsolute && l.absolute <= b.maxAbsolute && l.idle >= b.minIdle && l.idle <= b.maxIdle && l.idle <= l.absolute;
}
export function parseSessionLimits(value: unknown): SessionLimits {
  const o = obj(value, 'session limits');
  const limits = { absolute: directoryCount(o, 'absolute'), idle: directoryCount(o, 'idle') };
  return validSessionLimits(limits) ? limits : fail('valid session limits');
}
export function parseRateLimitNetworks(value: unknown): RateLimitNetworks {
  const o = obj(value, 'office networks');
  return { networks: str(o, 'networks'), environment: str(o, 'environment'), exempted: directoryCount(o, 'exempted') };
}
export function parseAttestationSettings(value: unknown): AttestationSettings {
  return { requireLockedBootloader: requiredBool(obj(value, 'attestation settings'), 'requireLockedBootloader') };
}
export function parseAccessExplanation(value: unknown): AccessExplanation {
  const o = obj(value, 'an access explanation response');
  const e = obj(o.explanation, 'an access explanation');
  return {
    appId: str(e, 'appId'), appName: str(e, 'appName'), userId: str(e, 'userId'), username: str(e, 'username'),
    allowed: requiredBool(e, 'allowed'), reason: str(e, 'reason'),
    accessMode: oneOf(e, 'accessMode', ['all_active_users', 'assigned_only'] as const),
    appEnabled: requiredBool(e, 'appEnabled'), clientEnabled: requiredBool(e, 'clientEnabled'), userStatus: str(e, 'userStatus'), userEndsAt: optStr(e, 'userEndsAt'),
    grants: list(e.grants, item => { const g = obj(item, 'a grant'); return { kind: oneOf(g, 'kind', ['direct', 'group'] as const), groupId: optStr(g, 'groupId'), groupName: optStr(g, 'groupName'), sourceConnectorId: optStr(g, 'sourceConnectorId'), expiresAt: optStr(g, 'expiresAt'), live: requiredBool(g, 'live') }; }),
    roles: list(e.roles, item => { const r = obj(item, 'a role grant'); return { role: str(r, 'role'), via: oneOf(r, 'via', ['direct', 'group'] as const), groupName: optStr(r, 'groupName') }; }),
    accessEndsAt: optStr(e, 'accessEndsAt'), authentication: parseAppAuthenticationPolicy(e.authentication),
    revision: directoryCount(e, 'revision'), authenticationRevision: directoryCount(e, 'authenticationRevision'), roleRevision: directoryCount(e, 'roleRevision'),
    requestable: requiredBool(e, 'requestable'),
  };
}
function parseProxyApp(value: unknown): ProxyApp {
  const p = obj(value, 'a proxy app');
  return { id: str(p, 'id'), appId: str(p, 'appId'), name: str(p, 'name'), host: str(p, 'host'), loginHeader: str(p, 'loginHeader'),
    bypass: strArray(p.bypass), sessionSeconds: directoryCount(p, 'sessionSeconds') };
}
export function parseProxyApps(value: unknown): ProxyApp[] {
  const o = obj(value, 'a proxy app list');
  return Array.isArray(o.proxyApps) ? o.proxyApps.map(parseProxyApp) : fail('array field "proxyApps"');
}
export function parseEdgeSecret(value: unknown): string {
  const s = str(obj(value, 'an edge secret'), 'edgeSecret');
  return /^[0-9a-f]{64}$/.test(s) ? s : fail('a 64-character edge secret');
}
export function parseAppRecordPage(value: unknown): DirectoryPage<AppRecord> {
 return directoryPage(value, 'records', parseAppRecord);
}
function requiredBool(o: Record<string, unknown>, key: string): boolean {
 const value = o[key]; return typeof value === 'boolean' ? value : fail(`boolean field "${key}"`);
}
export function parseAppAccessPage(value: unknown): AppAccessPage {
 const o = obj(value, 'an app access page');
 return { ...directoryPage(value, 'users', item => {
  const u = obj(item, 'an app access user');
  return { id: str(u,'id'), username: str(u,'username'), displayName: str(u,'displayName'), status: oneOf(u,'status',['active','disabled']),
   direct: requiredBool(u,'direct'), groupAssigned: requiredBool(u,'groupAssigned'), effective: requiredBool(u,'effective'), preview: requiredBool(u,'preview'),
   reason: oneOf(u,'reason',['user_disabled','app_disabled','client_disabled','all_active_users','direct_assignment','group_assignment','not_assigned']), directExpiresAt: optStr(u,'directExpiresAt') };
 }), app: parseAppRecord(o.app), losingAccess: directoryCount(o,'losingAccess'), gainingAccess: directoryCount(o,'gainingAccess') };
}
export function parseAppAccessGroups(value: unknown): DirectoryPage<AppAccessGroup> {
 return directoryPage(value,'groups',item => { const g=obj(item,'an assigned group'); return {id:str(g,'id'),name:str(g,'name'),assigned:requiredBool(g,'assigned')}; });
}

function enrollmentMethods(value: unknown): string[] {
 const methods = arr(value, 'factor methods').map(v => typeof v === 'string' && ['totp','push','webauthn'].includes(v) ? v : fail('permitted MFA method'));
 if (!methods.length || new Set(methods).size !== methods.length) return fail('nonempty distinct MFA methods');
 return methods;
}
export function parseEnrollmentStatus(value: unknown): EnrollmentStatus {
 const o=obj(value,'enrollment status');return {required:requiredBool(o,'required'),allowedMethods:enrollmentMethods(o.allowedMethods),deadline:directoryCount(o,'deadline'),enrolled:requiredBool(o,'enrolled'),restricted:requiredBool(o,'restricted'),...(o.exportOnly===true?{exportOnly:true}:{}),...(o.paymentPaused===true?{paymentPaused:true}:{}),...(o.accountHolder===true?{accountHolder:true}:{}),...(o.exportUntil!==undefined?{exportUntil:directoryCount(o,'exportUntil')}:{}),...(o.endReason==='holder'||o.endReason==='trial'||o.endReason==='payment'||o.endReason==='plan'?{endReason:o.endReason}:{})};
}
function enrollmentScope(o: Record<string, unknown>): EnrollmentPolicy['scope'] {
 const scope = str(o, 'scope');
 if (scope === 'organization' || scope === 'administrators') return scope;
 if (scope.startsWith('org:') && scope.length > 4 && scope.length <= 512) return `org:${scope.slice(4)}`;
 if (scope.startsWith('group:') && scope.length > 6 && scope.length <= 512) return `group:${scope.slice(6)}`;
 return fail('an enrollment policy scope');
}
export function parseEnrollmentPolicies(value: unknown): EnrollmentPolicy[] {
 return arr(obj(value,'enrollment policies').policies,'policies').map(v=>{const o=obj(v,'policy');return {scope:enrollmentScope(o),required:requiredBool(o,'required'),allowedMethods:enrollmentMethods(o.allowedMethods),graceSeconds:directoryCount(o,'graceSeconds'),revision:directoryCount(o,'revision')};});
}
export function parseEnrollmentPreview(value: unknown): EnrollmentPreview {
 const o=obj(value,'policy preview');return {affected:directoryCount(o,'affected'),missingFactor:directoryCount(o,'missingFactor'),restrictedSessions:directoryCount(o,'restrictedSessions'),canActivate:requiredBool(o,'canActivate')};
}

export function parseSyncDeliveries(value: unknown) {
  if (!Array.isArray(value)) return fail('delivery attempts');
  return value.map((item: unknown) => {
    const row = obj(item, 'delivery attempt');
    const recoverAfter = str(row, 'recoverAfter');
    if (!Number.isFinite(Date.parse(recoverAfter))) return fail('recovery timestamp');
    return { token: str(row, 'token'), userId: str(row, 'userId'), eventType: str(row, 'eventType'), recoverAfter };
  });
}

export function parseFailingDeliveries(value: unknown) {
  return arr(value, 'failing deliveries').map((item: unknown) => {
    const row = obj(item, 'a failing delivery');
    return { userId: str(row, 'userId'), eventType: str(row, 'eventType'), status: oneOf(row, 'status', ['pending', 'failed']),
      attempts: directoryCount(row, 'attempts'), lastError: str(row, 'lastError'), nextAttemptAt: optStr(row, 'nextAttemptAt'),
      httpStatus: row.httpStatus === undefined ? undefined : directoryCount(row, 'httpStatus'), errorBody: optStr(row, 'errorBody'), refusedAt: optStr(row, 'refusedAt') };
  });
}

/** Operator tasks: removals a receiver definitively refused (GET /api/admin/directory-tasks). */
export function parseRefusedRemovals(value: unknown) {
  return arr(value, 'refused removals').map((item: unknown) => {
    const row = obj(item, 'a refused removal');
    return { systemId: str(row, 'systemId'), systemName: str(row, 'systemName'), userId: str(row, 'userId'), username: str(row, 'username'),
      eventType: str(row, 'eventType'), httpStatus: directoryCount(row, 'httpStatus'), errorBody: str(row, 'errorBody'),
      attempts: directoryCount(row, 'attempts'), firstSeenAt: str(row, 'firstSeenAt'), lastAttemptAt: str(row, 'lastAttemptAt') };
  });
}

export function parseSyncReadBack(value: unknown): string {
  const row = obj(value, 'read-back');
  switch (str(row, 'state')) {
    case 'unsupported': return 'This signed webhook has no SCIM read-back endpoint. Check the receiving service directly.';
    case 'absent': return 'No matching remote user was observed.';
    case 'present':
      // A hosted server answers without the app's own ID.
      return `${row.remoteId === undefined ? 'A matching remote user' : `Matching remote user ${str(row, 'remoteId')}`} was observed. Inspect its attributes in the receiving service.`;
    default: return fail('read-back state');
  }
}

function parseProvisioningEvent(value: unknown): ProvisioningEvent {
  const e = obj(value, 'a provisioning event');
  return { type: str(e, 'type'), status: oneOf(e, 'status', ['pending', 'delivered', 'failed']), error: optStr(e, 'error'),
    attempts: directoryCount(e, 'attempts'), nextAttemptAt: optStr(e, 'nextAttemptAt'), updatedAt: str(e, 'updatedAt') };
}
export function parseProvisioningPage(value: unknown): DirectoryPage<ProvisioningRow> {
  return directoryPage(value, 'users', item => {
    const u = obj(item, 'a provisioning row');
    return { userId: str(u, 'userId'), username: str(u, 'username'), displayName: str(u, 'displayName'),
      desired: requiredBool(u, 'desired'), recorded: requiredBool(u, 'recorded'), acknowledged: requiredBool(u, 'acknowledged'),
      observed: oneOf(u, 'observed', ['', 'present_active', 'present_inactive', 'absent', 'unsupported']), observedAt: optStr(u, 'observedAt'),
      revision: directoryCount(u, 'revision'), blocked: requiredBool(u, 'blocked'),
      lastEvent: u.lastEvent == null ? undefined : parseProvisioningEvent(u.lastEvent) };
  });
}

function parseDriftEntry(value: unknown): DriftEntry {
  const e = obj(value, 'a drift entry');
  return { id: str(e, 'id'), username: optStr(e, 'username'), reason: str(e, 'reason') };
}
function parseDriftReport(value: unknown): DriftReport {
  const r = obj(value, 'a drift report');
  return { supported: requiredBool(r, 'supported'), complete: requiredBool(r, 'complete'), repaired: requiredBool(r, 'repaired'),
    listedUsers: directoryCount(r, 'listedUsers'), unrelated: directoryCount(r, 'unrelated'),
    missingCount: directoryCount(r, 'missingCount'), staleCount: directoryCount(r, 'staleCount'), orphanedCount: directoryCount(r, 'orphanedCount'),
    missing: list(r.missing, parseDriftEntry), stale: list(r.stale, parseDriftEntry), orphaned: list(r.orphaned, parseDriftEntry),
    groupsRequeued: directoryCount(r, 'groupsRequeued'), groupsOrphaned: directoryCount(r, 'groupsOrphaned'), listingError: optStr(r, 'listingError') };
}
export function parseReconcileJob(value: unknown): ReconcileJob {
  const j = obj(obj(value, 'a reconcile job response').job, 'a reconcile job');
  return { id: str(j, 'id'), systemId: str(j, 'systemId'), kind: oneOf(j, 'kind', ['preview', 'repair']),
    status: oneOf(j, 'status', ['queued', 'running', 'done', 'failed']), requestedBy: str(j, 'requestedBy'),
    attempts: directoryCount(j, 'attempts'), createdAt: str(j, 'createdAt'), startedAt: optStr(j, 'startedAt'), finishedAt: optStr(j, 'finishedAt'),
    error: optStr(j, 'error'), result: j.result == null ? undefined : parseDriftReport(j.result) };
}
export function parseReconcileJobs(value: unknown): ReconcileJob[] {
  return list(obj(value, 'a reconcile jobs response').jobs, job => parseReconcileJob({ job }));
}

export function parseOffboarding(value: unknown): Offboarding {
  const o = obj(value, 'an offboarding view');
  return {
    userId: str(o, 'userId'), active: requiredBool(o, 'active'), deleted: requiredBool(o, 'deleted'), acknowledged: requiredBool(o, 'acknowledged'), verified: requiredBool(o, 'verified'),
    logouts: list(o.logouts, parseLogoutDelivery),
    logoutsGivenUp: list(o.logoutsGivenUp, item => {
      const g = obj(item, 'a sign-out that was given up');
      return { app: str(g, 'app'), count: directoryCount(g, 'count'), at: str(g, 'at') };
    }),
    targets: list(o.targets, item => {
      const t = obj(item, 'an offboarding target');
      return { systemId: str(t, 'systemId'), systemName: optStr(t, 'systemName') ?? str(t, 'systemId'), systemType: optStr(t, 'systemType') ?? '', systemStatus: optStr(t, 'systemStatus') ?? '',
        revision: directoryCount(t, 'revision'), recorded: requiredBool(t, 'recorded'), acknowledged: requiredBool(t, 'acknowledged'), verified: requiredBool(t, 'verified'), contradicted: requiredBool(t, 'contradicted'), blocked: requiredBool(t, 'blocked'),
        observed: oneOf(t, 'observed', ['', 'present_active', 'present_inactive', 'absent', 'unsupported']), observedAt: optStr(t, 'observedAt'),
        lastEvent: t.lastEvent == null ? undefined : parseProvisioningEvent(t.lastEvent) };
    }),
  };
}

export function parseAccountLink(value: unknown): AccountLink {
  const o = obj(value, 'an account link');
  return { kind: oneOf(o, 'kind', ['activation', 'reset'] as const), delivery: oneOf(o, 'delivery', ['manual', 'email'] as const), link: optStr(o, 'link'), expiresAt: str(o, 'expiresAt'), queued: o.queued === true };
}

export function parseMailSettings(value: unknown): MailSettings {
  const o = obj(value, 'mail settings');
  return { host: optStr(o, 'host') ?? '', port: typeof o.port === 'number' ? o.port : 587, username: optStr(o, 'username') ?? '', from: optStr(o, 'from') ?? '',
    security: oneOf(o, 'security', ['tls', 'starttls'] as const), hasPassword: requiredBool(o, 'hasPassword'), configured: requiredBool(o, 'configured') };
}

function parseSCIMTokenRow(value: unknown): SCIMToken {
  const t = obj(value, 'a connector token');
  return { id: str(t, 'id'), scope: oneOf(t, 'scope', ['read', 'write'] as const), createdAt: str(t, 'createdAt'), lastUsedAt: optStr(t, 'lastUsedAt'), revokedAt: optStr(t, 'revokedAt') };
}

/** A freshly issued token: the raw value appears here exactly once. */
export function parseSCIMToken(value: unknown): SCIMToken & { token: string } {
  const t = obj(value, 'an issued connector token');
  return { ...parseSCIMTokenRow(t), token: str(t, 'token') };
}

export function parseSCIMConnector(value: unknown): SCIMConnector {
  const c = obj(value, 'a SCIM connector');
  return { id: str(c, 'id'), name: str(c, 'name'), status: oneOf(c, 'status', ['active', 'disabled'] as const), createdAt: str(c, 'createdAt'),
    tokens: list(c.tokens, parseSCIMTokenRow), users: directoryCount(c, 'users'), groups: directoryCount(c, 'groups') };
}

export function parseSCIMConnectors(value: unknown): { connectors: SCIMConnector[]; endpoint: string } {
  const o = obj(value, 'a connector listing');
  return { connectors: list(o.connectors, parseSCIMConnector), endpoint: optStr(o, 'endpoint') ?? '' };
}

function parseAppRolePrincipal(value: unknown): AppRolePrincipal {
  const p = obj(value, 'a role principal');
  return { id: str(p, 'id'), name: str(p, 'name') };
}

export function parseAppRole(value: unknown): AppRole {
  const r = obj(value, 'an app role');
  return { id: str(r, 'id'), appId: str(r, 'appId'), name: str(r, 'name'), description: optStr(r, 'description') ?? '', createdAt: str(r, 'createdAt'),
    users: list(r.users, parseAppRolePrincipal), groups: list(r.groups, parseAppRolePrincipal) };
}

export function parseAppRolesPage(value: unknown): { app: AppRecord; roles: AppRole[] } {
  const o = obj(value, 'an app roles page');
  return { app: parseAppRecord(o.app), roles: list(o.roles, parseAppRole) };
}
export function parseWorkstationApp(value: unknown): WorkstationApp {
  const o = obj(value, 'a workstation app');
  return { clientId: str(o, 'clientId'), clientName: str(o, 'clientName'), appId: str(o, 'appId'), enabled: bool(o, 'enabled'),
    deviceGrantEnabled: bool(o, 'deviceGrantEnabled'), deviceCodeTtl: directoryCount(o, 'deviceCodeTtl'),
    offlineWindow: directoryCount(o, 'offlineWindow'), groups: strArray(o.groups),
    requirePassword: bool(o, 'requirePassword'), macSignIn: bool(o, 'macSignIn') };
}
export function parseWorkstationApps(value: unknown): WorkstationApps {
  const o = obj(value, 'a workstation app list');
  return { apps: arr(o.apps, 'array field "apps"').map(parseWorkstationApp), issuer: str(o, 'issuer') };
}
export function parseDeviceCodeView(value: unknown): DeviceCodeView {
  const o = obj(value, 'a device sign-in');
  return { clientId: str(o, 'clientId'), clientName: str(o, 'clientName'), ipAddress: str(o, 'ipAddress'), createdAt: str(o, 'createdAt') };
}
