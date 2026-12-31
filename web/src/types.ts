export interface EnrollmentStatus { required: boolean; allowedMethods: string[]; deadline: number; enrolled: boolean; restricted: boolean; exportOnly?: boolean; paymentPaused?: boolean; accountHolder?: boolean; exportUntil?: number; endReason?: EndReason }
/** Why the organisation is being deleted; absent when the server doesn't know. */
export type EndReason = 'holder' | 'trial' | 'payment' | 'plan'
export interface EnrollmentPolicy { scope: 'organization' | 'administrators' | `group:${string}` | `org:${string}`; required: boolean; allowedMethods: string[]; graceSeconds: number; revision: number }
export interface EnrollmentPreview { affected: number; missingFactor: number; restrictedSessions: number; canActivate: boolean }

/** What the signed-in user may administer, computed by the server on every request. */
export interface Access { admin: boolean; helpdesk: boolean; auditor: boolean; appOwner: string[] }
export interface Delegations { helpdesk: boolean; auditor: boolean; appOwner: string[] }

export function canAdminister(a: Access | undefined): boolean {
  return Boolean(a && (a.admin || a.helpdesk || a.auditor || a.appOwner.length > 0));
}

/** A deleted account that can still be restored; it is erased at eraseAfter. */
export interface DeletedUser { id: string; username: string; displayName: string; email: string; role: 'admin' | 'user'; eraseAfter: string }

export const RECOVERY_STATES = ['ready', 'codes', 'passkeys', 'passkey_limit', 'policy'] as const;
export type RecoveryState = typeof RECOVERY_STATES[number];

export interface User {
  access?: Access;
  /** UTC instant after which the account is ended; absent means never. */
  endsAt?: string;
  enrollment?: EnrollmentStatus;
  id: string;
  username: string;
  displayName: string;
  email: string;
  role: 'user' | 'admin';
  status?: 'active' | 'disabled';
  /** Invited but no password yet; stays disabled until an activation link sets one. */
  pending?: boolean;
  emailVerifiedAt?: string;
  /** The directory or an administrator named another email; this one gets no links until settled. */
  emailUnsettled?: boolean;
  /** Set when an inbound SCIM connector owns the profile; name and email are then read-only here. */
  sourceConnectorId?: string;
  externalId?: string;
  locallyDisabled?: boolean;
  mfaMethods?: string[];
  createdAt?: string;
  /** Hosted customers only: 'ready', or what is missing to get back in after losing one sign-in method. */
  recoveryReadiness?: RecoveryState;
  /** Unused recovery codes predate keyed hashing; regenerating replaces them. */
  recoveryCodesNeedRegeneration?: boolean;
  /** The password was given, not chosen: every session is limited to replacing it. */
  passwordChangeRequired?: boolean;
  keyringEligible?: boolean;
  /** Hosted account holders only, while custom email domains are switched on. */
  customDomains?: boolean;
  /** Hosted staff administrators only: no account is mailed when an alert opens. */
  alertsUnmailed?: boolean;
  /** A hosted member's mailbox, separate from the sign-in email (multi-tenant only). */
  mailboxAddress?: string;
  /** Server release, sent only by /api/auth/me. */
  version?: string;
  securityNotice?: string;
}

export interface PairedSystem {
  id: string;
  name: string;
  systemType: string;
  description?: string;
  iconUrl?: string;
  callbackUrl: string;
  status: 'active' | 'failing' | 'disabled';
  lastSyncedAt?: string;
  createdAt: string;
  groupsEnabled: boolean;
  /** Scheduled repair interval; 0 = off. Only meaningful for SCIM. */
  reconcileHours: number;
  /** Set by a restore: nothing is delivered until a repair reconciliation has run. */
  provisioningHold: boolean;
  /** Undelivered changes that are still to be sent, and those the app refused. Hosted servers only. */
  waiting?: number;
  refused?: number;
}

/** An Active Directory connector's settings. The bind password and agent token never come back. */
export interface ADSettings {
  systemId: string;
  bindDn: string;
  baseDn: string;
  caPem: string;
  agentPublicKey: string;
  agentTokenSet: boolean;
  passwordTtlMinutes: number;
}

export type ADPasswordState = 'current' | 'locked' | 'pending' | 'stale' | 'rejected' | 'missing';

export interface ADPasswordStatus {
  userId: string;
  username: string;
  displayName: string;
  state: ADPasswordState;
  lastError?: string;
  deliveredAt?: string;
  expiresAt?: string;
}

export interface ActiveDirectory {
  ldapsUrl: string;
  /** KyIdentity's public entry-signing key, pinned in the agent configuration. */
  entrySigningKey: string;
  settings: ADSettings;
  passwords: ADPasswordStatus[];
}

/** The PUT body; an empty bindPassword keeps the current one. */
export type ADSettingsInput = Pick<ADSettings, 'bindDn' | 'baseDn' | 'caPem' | 'agentPublicKey' | 'passwordTtlMinutes'> & {
  ldapsUrl: string;
  bindPassword: string;
};

export interface NativeDevice {
  id: string;
  userId: string;
  deviceName: string;
  deviceIdentifier: string;
  platform?: string;
  pushToken?: string;
  isMfaApprover: boolean;
  canSignOn: boolean;
  attestedLevel: 'none' | 'tee' | 'strongbox' | 'appattest';
  bootState: string;
  lastSeenAt?: string;
  createdAt: string;
}

export interface BrowserSession {
  id: string;
  current: boolean;
  ipAddress: string;
  userAgent: string;
  factorMethod: string;
  createdAt: string;
  lastActiveAt: string;
  expiresAt: string;
  /** Set for a workstation session: the workstation app's name. */
  workstationApp?: string;
}

export interface AppGrant {
  clientId: string;
  clientName: string;
  tokens: number;
  issuedAt: string;
  expiresAt: string;
}

export interface LogoutDelivery {
  id: string;
  clientId: string;
  clientName: string;
  status: 'queued' | 'delivered' | 'failed';
  /** Queued until the app is on again: no due time and nothing to retry. */
  waiting: boolean;
  attempts: number;
  lastError: string;
  nextAttemptAt: string;
  /** While queued after an attempt: since when the app has not taken it. */
  updatedAt: string;
}

export interface SessionInventory {
  sessions: BrowserSession[];
  apps: AppGrant[];
  logouts: LogoutDelivery[];
}

export interface Passkey {
  id: string;
  name: string;
  backupEligible: boolean;
  backupState: boolean;
  lastUsedAt?: string;
  createdAt: string;
}

export interface Application {
  id: string;
  /** source:id. Client and custom ids are separate spaces, so id alone can collide. */
  key: string;
  /** Where the card came from, which decides the endpoint that edits it. */
  source?: 'client' | 'custom';
  name: string;
  url: string;
  iconName: string;
  description?: string;
  sortOrder?: number;
  enabled: boolean;
  /** The billing portal: a way to keep a plan, never something to export from. */
  portal?: boolean;
}

/** How one user arranges their own launcher. Cosmetic: it never grants or removes access. */
export interface LauncherPrefs {
  layout: 'tiles' | 'dock';
  groups: { name: string; apps: string[] }[];
  hidden: string[];
}

export interface Launcher {
  applications: Application[];
  preferences: LauncherPrefs | null;
}

export interface OAuthClient {
  id: string;
  clientName: string;
  clientType: 'public' | 'confidential';
  redirectUris: string[];
  allowedScopes: string[];
  postLogoutRedirectUris: string[];
  backchannelLogoutUri?: string;
  launchUrl?: string;
  /** Launcher card name; empty uses clientName. */
  launcherName: string;
  /** Who sees the launcher card; '' is unset (everyone). Display only, never access. */
  launcherAudience: '' | 'everyone' | 'admins';
  enabled: boolean;
  createdAt: string;
}

export interface AuditEvent {
  id: string;
  actorId?: string;
  actorUsername?: string;
  personUsername?: string;
  action: string;
  targetId?: string;
  targetType?: string;
  ipAddress: string;
  userAgent: string;
  outcome: 'success' | 'failure' | 'denied';
  detailsJson?: string;
  createdAt: string;
}

export interface BackupDrillCheck {
  name: string;
  passed: boolean;
  message: string;
}

export interface BackupDrillResult {
  passed: boolean;
  duration_ms: number;
  checks: BackupDrillCheck[];
  error_message?: string;
}

export interface DepositReceipt {
  capsuleId: string;
  digest: string;
  sizeBytes: number;
  depositedAt: string;
}

export interface LocalCopy {
  name: string;
  sizeBytes: number;
  createdAt: string;
}

export interface BackupRunResult {
  capsuleId: string;
  sizeBytes: number;
  localPath?: string;
  localError?: string;
  receipt?: DepositReceipt;
}

export interface BackupStatus {
  paired: boolean;
  keyPinned: boolean;
  recovery_url?: string;
  recovery_key_id?: string;
  recovery_key_error?: string;
  threshold?: number;
  total_shares?: number;
  last_deposit?: DepositReceipt;
  intervalSec?: number;
  minIntervalSec?: number;
  nextRunAt?: string;
  localDir?: string;
  localKeep?: number;
  localCopies: LocalCopy[];
  localError?: string;
  members: string[];
  app_name: string;
  app_version: string;
}

export interface DirectoryGroup {
  id: string;
  name: string;
  description: string;
  /** Set when an inbound SCIM connector owns the group's name and members. */
  sourceConnectorId?: string;
  externalId?: string;
  memberCount: number;
  member: boolean;
  /** On when the group creates shared resources in suite apps. */
  suite: boolean;
  createdAt: string;
  updatedAt: string;
}

/** A group's suite (shared resources) settings. */
export interface SuiteGroupSettings {
  enabled: boolean;
  slug?: string;
  apps: { id: string; enabled: boolean }[];
}

export interface GroupUser {
  id: string;
  username: string;
  displayName: string;
  email: string;
  status: 'active' | 'disabled';
  member: boolean;
  /** UTC instant the membership ends; absent means it does not expire. */
  expiresAt?: string;
}

export interface DirectoryPage<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface AppAuthenticationPolicy {
 mode: 'reuse' | 'fresh' | 'max_age';
 primaryMaxAge: number;
 factor: 'password' | 'mfa' | 'passkey';
 factorMaxAge: number;
 refreshIdle: number;
 refreshLifetime: number;
}

export interface RequestableApp { appId: string; name: string; pending: boolean }
export interface AccessRequest {
  id: string; appId: string; appName: string; userId: string; username: string; reason: string;
  durationSeconds: number; status: 'pending' | 'approved' | 'denied' | 'cancelled' | 'expired';
  createdAt: string; expiresAt: string; decidedAt?: string; decidedBy?: string; decisionNote?: string;
}
export interface OwnAccessRequests { requestable: RequestableApp[]; requests: AccessRequest[] }

export interface AlertDelivery { pending: number; delivered: number; failed: number; skipped: number; lastError: string }
export interface Alert {
  id: string; rule: string; key: string; severity: 'critical' | 'warning'; title: string; summary: string;
  status: 'open' | 'acknowledged' | 'resolved'; count: number; firstSeen: string; lastSeen: string;
  acknowledgedAt?: string; acknowledgedBy?: string; resolvedAt?: string; delivery: AlertDelivery;
}
export interface AlertRecipient { id: string; username: string }
export interface AlertSettings { loginFailureThreshold: number; loginFailureWindowSeconds: number; loginSprayAccounts: number; loginSprayWindowSeconds: number; recipients: AlertRecipient[] }

export interface AccessGrant { kind: 'direct' | 'group'; groupId?: string; groupName?: string; sourceConnectorId?: string; expiresAt?: string; live: boolean }
export interface RoleGrant { role: string; via: 'direct' | 'group'; groupName?: string }
export interface AccessExplanation {
  appId: string; appName: string; userId: string; username: string; allowed: boolean; reason: string;
  accessMode: 'all_active_users' | 'assigned_only'; appEnabled: boolean; clientEnabled: boolean; userStatus: string; userEndsAt?: string;
  grants: AccessGrant[]; roles: RoleGrant[]; accessEndsAt?: string; authentication: AppAuthenticationPolicy;
  revision: number; authenticationRevision: number; roleRevision: number; requestable: boolean;
}

export interface AppRecord {
 /** Users who lack access may ask for this app. */
 requestable: boolean;
 authentication: AppAuthenticationPolicy;
 authenticationRevision: number;
 roleRevision: number;
 legacyRoleClaim: boolean;
 groupsClaim: boolean;
  accessMode: 'all_active_users' | 'assigned_only';
  enabled: boolean;
  id: string;
  revision: number;
  clientId: string;
  clientName: string;
  launcherId: string;
  launcherName: string;
  systemId: string;
  systemName: string;
  /** Set when the launcher card is a forward-auth proxy app. */
  proxyHost: string;
}

/** A forward-auth proxy app (docs/FORWARD-AUTH.md); the edge secret is never listed. */
export interface ProxyApp {
  id: string; appId: string; name: string; host: string; loginHeader: string; bypass: string[]; sessionSeconds: number;
}

export interface AppAccessUser {
 id: string; username: string; displayName: string; status: 'active' | 'disabled';
 /** UTC instant the direct grant ends; absent means it does not expire. */
 directExpiresAt?: string;
 direct: boolean; groupAssigned: boolean; effective: boolean; preview: boolean;
 reason: 'user_disabled' | 'app_disabled' | 'client_disabled' | 'all_active_users' | 'direct_assignment' | 'group_assignment' | 'not_assigned';
}
export interface AppAccessGroup { id: string; name: string; assigned: boolean }
export interface AppAccessPage extends DirectoryPage<AppAccessUser> { app: AppRecord; losingAccess: number; gainingAccess: number }

export type ObservedState = '' | 'present_active' | 'present_inactive' | 'absent' | 'unsupported';
export interface ProvisioningEvent {
  type: string; status: 'pending' | 'delivered' | 'failed'; error?: string; attempts: number; nextAttemptAt?: string; updatedAt: string;
}
export interface ProvisioningRow {
  userId: string; username: string; displayName: string;
  desired: boolean; recorded: boolean; acknowledged: boolean;
  observed: ObservedState; observedAt?: string; revision: number; blocked: boolean; lastEvent?: ProvisioningEvent;
}
export interface DriftEntry { id: string; username?: string; reason: string }
export interface DriftReport {
  supported: boolean; complete: boolean; repaired: boolean;
  listedUsers: number; unrelated: number; missingCount: number; staleCount: number; orphanedCount: number;
  missing: DriftEntry[]; stale: DriftEntry[]; orphaned: DriftEntry[];
  groupsRequeued: number; groupsOrphaned: number; listingError?: string;
}
export interface ReconcileJob {
  id: string; systemId: string; kind: 'preview' | 'repair'; status: 'queued' | 'running' | 'done' | 'failed';
  requestedBy: string; attempts: number; createdAt: string; startedAt?: string; finishedAt?: string; error?: string; result?: DriftReport;
}

export interface OffboardingTarget {
  systemId: string; systemName: string; systemType: string; systemStatus: string; revision: number;
  recorded: boolean; acknowledged: boolean; observed: ObservedState; observedAt?: string; verified: boolean; contradicted: boolean; blocked: boolean;
  lastEvent?: ProvisioningEvent;
}
export interface Offboarding {
  userId: string; active: boolean; deleted: boolean; targets: OffboardingTarget[]; logouts: LogoutDelivery[]; acknowledged: boolean; verified: boolean;
  /** Sign-outs an app never took and that are too old to be tried on. */
  logoutsGivenUp: { app: string; count: number; at: string }[];
}

/** An app a new member of a hosted organisation can open; `everyone` marks one no grant or removal affects. */
export interface MemberApp { id: string; name: string; everyone: boolean }
export interface AccountLink { kind: 'activation' | 'reset'; delivery: 'manual' | 'email'; link?: string; expiresAt: string;
  /** The mail with it isn't sent yet; the server keeps trying. */
  queued?: boolean }
export interface MailSettings { host: string; port: number; username: string; from: string; security: 'tls' | 'starttls'; hasPassword: boolean; configured: boolean }

export interface SCIMToken { id: string; scope: 'read' | 'write'; createdAt: string; lastUsedAt?: string; revokedAt?: string }
export interface SCIMConnector { id: string; name: string; status: 'active' | 'disabled'; createdAt: string; tokens: SCIMToken[]; users: number; groups: number }

export interface AppRolePrincipal { id: string; name: string }
export interface AppRole { id: string; appId: string; name: string; description: string; createdAt: string; users: AppRolePrincipal[]; groups: AppRolePrincipal[] }
export interface AttestationSettings { requireLockedBootloader: boolean }
// Browser session lifetime and idle limit, in seconds.
export interface SessionLimits { absolute: number; idle: number }
export interface RateLimitNetworks { networks: string; environment: string; exempted: number }
// A workstation login app (device grant for Himmelblau); lifetimes in seconds.
export interface WorkstationApp {
  clientId: string; clientName: string; appId: string; enabled: boolean;
  deviceGrantEnabled: boolean; deviceCodeTtl: number; offlineWindow: number; groups: string[];
  requirePassword: boolean; macSignIn: boolean;
}
export interface WorkstationApps { apps: WorkstationApp[]; issuer: string }
// What a user code would sign in to, shown before the user approves it.
export interface DeviceCodeView { clientId: string; clientName: string; ipAddress: string; createdAt: string }
