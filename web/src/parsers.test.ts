import { parseSessionLimits, parseSessionInventory, parseAppRecordPage, parseAppAccessPage, parsePairingToken, parseDevice, parseEnrollmentPolicies, parseProvisioningPage, parseReconcileJobs, parseOffboarding, parseAccountLink, parseMailSettings, parseUser, parseSCIMConnectors, parseSCIMToken, parseAppRolesPage, parseFailingDeliveries, parseRefusedRemovals, parseProxyApps, parseEdgeSecret, parseSyncReadBack } from './parsers';
import { describe, expect, it } from 'vitest';
import {
  parseAccessExplanation,
  parseAccessRequest,
  parseAlert,
  parseAlertPage,
  parseAlertSettings,
  parseAttestationSettings,
  parseGroupPage,
  parseGroupUserPage,
  parseApplications,
  parseLauncher,
  parseAuditPage,
  parseAuthStep,
  parseBeginLogin,
  parseBeginRegistration,
  parseMe,
  parseOAuthClients,
  parseOIDCIssuer,
  parsePairedSystems,
  parsePasskeys,
  parseSuccess,
  parseUsers,
  parseDeletedUsers,
  parseUserDirectory,
} from './parsers';

const user = {
  id: 'u1',
  username: 'ada',
  displayName: 'Ada',
  email: 'ada@x.test',
  role: 'admin',
  status: 'active',
};

describe('parseUser', () => {
  it('carries a validated account security notice without inventing one', () => {
    expect(parseMe({ ...user, securityNotice: 'Your password was reset.' }).securityNotice).toBe('Your password was reset.');
    expect(parseMe(user).securityNotice).toBeUndefined();
    expect(parseMe({ ...user, securityNotice: { html: 'unsafe' } }).securityNotice).toBeUndefined();
  });
  it('reads a well-formed user', () => {
    const parsed = parseMe(user);
    expect(parsed.role).toBe('admin');
    expect(parsed.status).toBe('active');
  });

  it('accepts the wrapped shape /api/auth/me may return', () => {
    expect(parseMe({ user }).username).toBe('ada');
  });

  it('reads the forced password change only when the server says so', () => {
    expect(parseMe({ ...user, passwordChangeRequired: true }).passwordChangeRequired).toBe(true);
    expect(parseMe(user).passwordChangeRequired).toBe(false);
    expect(parseMe({ ...user, passwordChangeRequired: 'true' }).passwordChangeRequired).toBe(false);
  });

  // A security state the UI does not understand must not be rendered as a safe one. If the
  // API grows `locked` or `pending`, showing that account as active is worse than failing.
  it.each(['locked', 'pending', '', undefined, null, 'ADMIN'])(
    'refuses the unknown status %p rather than defaulting to active',
    (status) => {
      expect(() => parseMe({ ...user, status })).toThrow(/status/);
    },
  );

  it.each(['superuser', 'root', '', undefined, null])(
    'refuses the unknown role %p rather than defaulting to user',
    (role) => {
      expect(() => parseMe({ ...user, role })).toThrow(/role/);
    },
  );

  // The specific bug this guards: an error body reaching a parser that shrugs and invents
  // a valid account.
  it('refuses an error body where a user was expected', () => {
    expect(() => parseMe({ error: 'unauthorized' })).toThrow();
  });

  // Anything but a literal true leaves the notice off; a malformed flag must not nag.
  it('reads the legacy recovery codes flag only when it is true', () => {
    expect(parseMe({ ...user, recoveryCodesNeedRegeneration: true }).recoveryCodesNeedRegeneration).toBe(true);
    expect(parseMe({ ...user, recoveryCodesNeedRegeneration: false }).recoveryCodesNeedRegeneration).toBe(false);
    expect(parseMe({ ...user, recoveryCodesNeedRegeneration: 'true' }).recoveryCodesNeedRegeneration).toBe(false);
    expect(parseMe(user).recoveryCodesNeedRegeneration).toBe(false);
  });

  it('reads the recovery readiness and ignores a state it does not know', () => {
    expect(parseMe({ ...user, recoveryReadiness: 'codes' }).recoveryReadiness).toBe('codes');
    expect(parseMe({ ...user, recoveryReadiness: 'later' }).recoveryReadiness).toBeUndefined();
    expect(parseMe(user).recoveryReadiness).toBeUndefined();
  });

  it('carries an account end date through and leaves it absent when unset', () => {
    expect(parseMe({ ...user, endsAt: '2026-06-01T07:30:00Z' }).endsAt).toBe('2026-06-01T07:30:00Z');
    expect(parseMe(user).endsAt).toBeUndefined();
  });

  it('reads delegated access and refuses a malformed block rather than inventing one', () => {
    const access = { admin: false, helpdesk: true, auditor: false, appOwner: ['app-1'] };
    expect(parseMe({ ...user, access }).access).toEqual(access);
    expect(parseMe(user).access).toBeUndefined();
    expect(() => parseMe({ ...user, access: { admin: 'yes' } })).toThrow(/admin/);
  });

  it('rejects a users list containing one malformed entry', () => {
    expect(() => parseUsers({ users: [user, { ...user, role: 'wizard' }] })).toThrow(/role/);
  });

  it('treats an omitted users array as empty rather than failing', () => {
    expect(parseUsers({})).toEqual([]);
  });

  it('reads the deleted accounts, and refuses one without its date', () => {
    const deleted = { id: 'd1', username: 'gone', displayName: '', email: 'gone@x.test', role: 'admin', deletedAt: '2026-12-01T00:00:00Z', eraseAfter: '2026-12-31T00:00:00Z' };
    expect(parseDeletedUsers({ users: [deleted], appsErase: true })).toEqual({ users: [{ id: 'd1', username: 'gone', displayName: '', email: 'gone@x.test', role: 'admin', eraseAfter: '2026-12-31T00:00:00Z' }], appsErase: true });
    expect(parseDeletedUsers({ users: null })).toEqual({ users: [], appsErase: false });
    expect(() => parseDeletedUsers({ users: [{ ...deleted, eraseAfter: undefined }] })).toThrow(/eraseAfter/);
  });

  it('reads the mailbox domains only when a hosted customer org sends them', () => {
    expect(parseUserDirectory({ users: [user] }).mailboxDomains).toBeUndefined();
    const hosted = parseUserDirectory({ users: [{ ...user, mailboxAddress: 'a@example.com' }], mailboxDomains: ['example.com'] });
    expect(hosted.mailboxDomains).toEqual(['example.com']);
    expect(hosted.users[0]!.mailboxAddress).toBe('a@example.com');
    expect(parseUserDirectory({ users: [], mailboxDomains: [] }).mailboxDomains).toEqual([]);
    expect(parseUserDirectory({ users: [], mailboxDomains: null }).mailboxDomains).toEqual([]);
  });

  it('reads the apps for a new member only when a hosted customer org sends them', () => {
    expect(parseUserDirectory({ users: [user] }).staffNamesToChange).toBeUndefined();
    expect(parseUserDirectory({ users: [user], staffNamesToChange: ['u1'] }).staffNamesToChange).toEqual(['u1']);
    expect(parseUserDirectory({ users: [user] }).memberApps).toBeUndefined();
    expect(parseUserDirectory({ users: [], memberApps: [{ id: 'd', name: 'Drive', everyone: false }] }).memberApps).toEqual([{ id: 'd', name: 'Drive', everyone: false }]);
    expect(() => parseUserDirectory({ users: [], memberApps: [{ name: 'Drive' }] })).toThrow(/id/);
    expect(parseUserDirectory({ users: [] }).memberAppsUnavailable).toBe(false);
    expect(parseUserDirectory({ users: [], memberApps: [], memberAppsUnavailable: true }).memberAppsUnavailable).toBe(true);
  });
});

describe('parseOAuthClients', () => {
  const client = {
    id: 'c1',
    clientName: 'App',
    clientType: 'confidential',
    redirectUrisJson: '[]',
    allowedScopesJson: '[]',
  };

  it('reads a well-formed client', () => {
    expect(parseOAuthClients({ clients: [client] })[0].clientType).toBe('confidential');
  });

  it('decodes registered URLs and scopes at the API boundary', () => {
    const parsed = parseOAuthClients({
      clients: [{ ...client, redirectUrisJson: '["https://app.test/callback"]', allowedScopesJson: '["openid","email"]' }],
    })[0];
    expect(parsed.redirectUris).toEqual(['https://app.test/callback']);
    expect(parsed.allowedScopes).toEqual(['openid', 'email']);
  });

  it('refuses malformed registered URL metadata', () => {
    expect(() => parseOAuthClients({ clients: [{ ...client, redirectUrisJson: '[1]' }] })).toThrow(
      /redirectUrisJson/,
    );
  });

  it('reads launcher name and audience, defaulting to unset', () => {
    expect(parseOAuthClients({ clients: [client] })[0]).toMatchObject({ launcherName: '', launcherAudience: '' });
    const parsed = parseOAuthClients({ clients: [{ ...client, launcherName: 'Chat', launcherAudience: 'admins' }] })[0];
    expect(parsed).toMatchObject({ launcherName: 'Chat', launcherAudience: 'admins' });
    expect(() => parseOAuthClients({ clients: [{ ...client, launcherAudience: 'staff' }] })).toThrow(/launcherAudience/);
  });

  // Defaulting an unknown type to `public` silently downgrades how the UI describes the
  // client's authentication.
  it.each(['native', '', undefined])('refuses the unknown client type %p', (clientType) => {
    expect(() => parseOAuthClients({ clients: [{ ...client, clientType }] })).toThrow(
      /clientType/,
    );
  });
});

describe('parseOIDCIssuer', () => {
  it('reads the configured issuer and removes its trailing slash', () => {
    expect(parseOIDCIssuer({ issuer: 'https://auth.example.test/' })).toBe(
      'https://auth.example.test',
    );
  });
});

describe('parsePairedSystems', () => {
  const system = { id: 's1', name: 'S', callbackUrl: 'https://x.test', status: 'failing' };

  it('reads every known status', () => {
    for (const status of ['active', 'failing', 'disabled']) {
      expect(parsePairedSystems({ systems: [{ ...system, status }] })[0].status).toBe(status);
    }
  });

  it('refuses an unknown system status rather than reporting it active', () => {
    expect(() => parsePairedSystems({ systems: [{ ...system, status: 'paused' }] })).toThrow(
      /status/,
    );
  });

  it('defaults groupsEnabled to false when absent', () => {
    expect(parsePairedSystems({ systems: [system] })[0].groupsEnabled).toBe(false);
    expect(parsePairedSystems({ systems: [{ ...system, groupsEnabled: true }] })[0].groupsEnabled).toBe(true);
  });

  it('defaults provisioningHold to false, and reads a connector held after a restore', () => {
    expect(parsePairedSystems({ systems: [system] })[0].provisioningHold).toBe(false);
    expect(parsePairedSystems({ systems: [{ ...system, provisioningHold: true }] })[0].provisioningHold).toBe(true);
  });

  it('defaults reconcileHours to 0 and refuses negative or fractional values', () => {
    expect(parsePairedSystems({ systems: [system] })[0].reconcileHours).toBe(0);
    expect(parsePairedSystems({ systems: [{ ...system, reconcileHours: 24 }] })[0].reconcileHours).toBe(24);
    expect(() => parsePairedSystems({ systems: [{ ...system, reconcileHours: -1 }] })).toThrow(/reconcileHours/);
    expect(() => parsePairedSystems({ systems: [{ ...system, reconcileHours: 1.5 }] })).toThrow(/reconcileHours/);
  });
});

describe('parseAuditPage', () => {
  const event = {
    id: 'e1',
    action: 'admin.user_deleted',
    outcome: 'denied',
    ipAddress: '1.2.3.4',
    userAgent: 'test',
    createdAt: 'now',
  };

  it('preserves a denied outcome', () => {
    expect(parseAuditPage({ auditEvents: [event], total: 1 }).events[0].outcome).toBe('denied');
  });

  // Rendering an unrecognised outcome as "success" turns the audit view into a source of
  // false assurance, which is the one thing it may never be.
  it('refuses an unknown outcome rather than showing it as success', () => {
    expect(() => parseAuditPage({ auditEvents: [{ ...event, outcome: 'partial' }] })).toThrow(
      /outcome/,
    );
  });

  it('keeps who the event is about', () => {
    expect(parseAuditPage({ auditEvents: [{ ...event, personUsername: 'mika' }] }).events[0].personUsername).toBe('mika');
    expect(parseAuditPage({ auditEvents: [event] }).events[0].personUsername).toBeUndefined();
  });

  it('falls back to the event count when total is missing', () => {
    expect(parseAuditPage({ auditEvents: [event] }).total).toBe(1);
  });
});

describe('parseAuthStep', () => {
  it('reads an MFA challenge', () => {
    const step = parseAuthStep({
      success: false,
      mfaRequired: true,
      mfaMethods: ['totp', 'push'],
      mfaToken: 't',
      challengeId: 'c',
      matchDigits: '42',
      decoyDigits: ['11', '99'],
    });
    expect(step).toMatchObject({
      success: false,
      mfaRequired: true,
      mfaMethods: ['totp', 'push'],
      matchDigits: '42',
    });
    expect(step.user).toBeUndefined();
  });

  it('parses the user on a completed login', () => {
    expect(parseAuthStep({ success: true, user }).user?.role).toBe('admin');
  });

  // A login response carrying a user the parser cannot validate must fail the login, not
  // sign the operator in as an invented account.
  it('fails a login whose user carries an unknown role', () => {
    expect(() => parseAuthStep({ success: true, user: { ...user, role: 'wizard' } })).toThrow(
      /role/,
    );
  });
});

describe('parseApplications', () => {
  it('keeps the card source the launcher needs to pick an edit endpoint', () => {
    const [client, custom] = parseApplications({
      applications: [
        { id: 'kydns', name: 'KyDNS', url: 'https://dns.x.test', iconName: 'globe', source: 'client' },
        { id: 'a1', name: 'Portainer', url: 'https://p.x.test', iconName: 'favicon', source: 'custom' },
      ],
    });
    expect(client.source).toBe('client');
    expect(custom.source).toBe('custom');
  });

  it('leaves an undescribed card without a description rather than inventing one', () => {
    const [app] = parseApplications({
      applications: [{ id: 'kydns', name: 'KyDNS', url: 'https://dns.x.test', iconName: 'favicon' }],
    });
    expect(app.description).toBeUndefined();
    expect(app.source).toBeUndefined();
  });

  it('keeps the server key, and derives one for admin cards that carry none', () => {
    const [client, admin] = parseApplications({
      applications: [
        { id: 'x', key: 'client:x', name: 'X', url: 'https://x.test', source: 'client' },
        { id: 'a1', name: 'Wiki', url: 'https://w.test' },
      ],
    });
    expect(client.key).toBe('client:x');
    expect(admin.key).toBe('custom:a1');
  });
});

describe('parseLauncher', () => {
  it('reads saved preferences alongside the apps', () => {
    const l = parseLauncher({
      applications: [{ id: 'x', key: 'client:x', name: 'X', url: 'https://x.test' }],
      preferences: { layout: 'dock', groups: [{ name: 'Daily', apps: ['client:x'] }], hidden: null },
    });
    expect(l.applications).toHaveLength(1);
    expect(l.preferences).toEqual({ layout: 'dock', groups: [{ name: 'Daily', apps: ['client:x'] }], hidden: [] });
  });

  it('treats missing preferences as never customised', () => {
    expect(parseLauncher({ applications: [], preferences: null }).preferences).toBeNull();
  });

  it('refuses a layout it does not know', () => {
    expect(() => parseLauncher({ applications: [], preferences: { layout: 'grid', groups: [], hidden: [] } })).toThrow();
  });

  it('drops a source it does not recognise instead of trusting it', () => {
    const [app] = parseApplications({
      applications: [{ id: 'x', name: 'X', url: 'https://x.test', iconName: 'globe', source: 'admin' }],
    });
    expect(app.source).toBeUndefined();
  });
});

describe('parsePasskeys', () => {
  const passkey = {
    id: 'p1',
    name: 'YubiKey',
    backupEligible: true,
    backupState: true,
    createdAt: '2026-01-01T00:00:00Z',
  };

  // The server answers with a bare array, not one wrapped in an object.
  it('reads the bare array the server sends', () => {
    expect(parsePasskeys([passkey])[0].name).toBe('YubiKey');
  });

  it('treats a missing lastUsedAt as never-used rather than inventing a date', () => {
    expect(parsePasskeys([passkey])[0].lastUsedAt).toBeUndefined();
  });

  // backupEligible is the whole reason the UI can tell a synced passkey from a
  // device-bound one; losing it would silently erase that distinction.
  it('preserves backupEligible false as a device-bound passkey', () => {
    expect(parsePasskeys([{ ...passkey, backupEligible: false }])[0].backupEligible).toBe(false);
  });

  it('rejects a passkey list containing one malformed entry', () => {
    expect(() => parsePasskeys([passkey, { ...passkey, id: undefined }])).toThrow(/id/);
  });

  it('treats a null response as empty rather than failing', () => {
    expect(parsePasskeys(null)).toEqual([]);
  });
});

describe('parseBeginRegistration', () => {
  const begin = {
    challenge: 'c',
    rpId: 'kyidentity.test',
    rpName: 'KyIdentity',
    userHandle: 'uh',
    username: 'ada',
    excludeCredentials: ['e1', 'e2'],
  };

  it('reads a well-formed registration ceremony', () => {
    expect(parseBeginRegistration(begin)).toEqual(begin);
  });

  it('treats a missing excludeCredentials as an empty list', () => {
    const { excludeCredentials, ...rest } = begin;
    void excludeCredentials;
    expect(parseBeginRegistration(rest).excludeCredentials).toEqual([]);
  });

  it('refuses a response missing the challenge', () => {
    const { challenge, ...rest } = begin;
    void challenge;
    expect(() => parseBeginRegistration(rest)).toThrow(/challenge/);
  });
});

describe('parseBeginLogin', () => {
  it('reads a well-formed login ceremony', () => {
    const begin = { challenge: 'c', rpId: 'kyidentity.test', allowCredentials: ['a1'] };
    expect(parseBeginLogin(begin)).toEqual(begin);
  });

  it('refuses a response missing the rpId', () => {
    expect(() => parseBeginLogin({ challenge: 'c', allowCredentials: [] })).toThrow(/rpId/);
  });
});

describe('parseSuccess', () => {
  it('accepts an explicit success', () => {
    expect(parseSuccess({ success: true })).toBe(true);
  });

  // A response that merely omits `success: false` must not be read as a completed
  // operation — that is exactly the shape an error body with a different key would take.
  it('refuses a response where success is not true', () => {
    expect(() => parseSuccess({ success: false })).toThrow(/success/);
    expect(() => parseSuccess({ error: 'step_up_required' })).toThrow(/success/);
  });
});


describe('group directory pages', () => {
  const group = { id: 'g1', name: 'Operations', description: '', member: true, memberCount: 3, suite: true, createdAt: '2026-09-05T00:00:00Z', updatedAt: '2026-09-05T00:00:00Z' };
  const page = { groups: [group], total: 4, limit: 25, offset: 0 };
  it('preserves membership and pagination without interpreting names as roles', () => {
    expect(parseGroupPage(page)).toEqual({ items: [group], total: 4, limit: 25, offset: 0 });
    const member = { id: 'u1', username: 'ada', displayName: 'Ada', email: 'ada@example.test', status: 'disabled', member: false };
    expect(parseGroupUserPage({ users: [member], total: 1, limit: 25, offset: 0 }).items).toEqual([member]);
  });
  it('rejects malformed membership and pagination', () => {
    for (const invalid of [{ ...page, limit: 0 }, { ...page, offset: -1 }, { ...page, total: 1.5 }, { ...page, groups: [{ ...group, member: 'false' }] }, { ...page, groups: [{ ...group, memberCount: -1 }] }]) {
      expect(() => parseGroupPage(invalid)).toThrow();
    }
    expect(() => parseGroupUserPage({ users: [{ ...user, status: 'unknown', member: false }], limit: 25, offset: 0, total: 1 })).toThrow();
  });
});

it('validates app registry references and revisions', () => {
  const record = { id: 'app', revision: 1, authenticationRevision: 1, roleRevision: 0, legacyRoleClaim: true, requestable: false, groupsClaim: false, authentication: { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 0, refreshIdle: 0, refreshLifetime: 0 }, accessMode: 'assigned_only', enabled: true, clientId: 'client', clientName: 'Example', launcherId: '', launcherName: '', systemId: '', systemName: '', proxyHost: '' };
  const page = { records: [record], total: 1, limit: 25, offset: 0 };
  expect(parseAppRecordPage(page).items[0]).toEqual(record);
  expect(() => parseAppRecordPage({ ...page, records: [{ ...record, revision: 0 }] })).toThrow();
  expect(() => parseAppRecordPage({ ...page, records: [{ ...record, clientId: '' }] })).toThrow();
  expect(() => parseAppRecordPage({ ...page, records: [{ ...record, systemId: 42 }] })).toThrow();
});

it('validates effective-access decisions and preview metadata', () => {
 const app = { id: 'app', revision: 1, authenticationRevision: 1, roleRevision: 0, legacyRoleClaim: true, requestable: false, groupsClaim: false, authentication: { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 0, refreshIdle: 0, refreshLifetime: 0 }, accessMode: 'assigned_only', enabled: true, clientId: 'c', clientName: 'C', launcherId: '', launcherName: '', systemId: '', systemName: '' };
 const user = { id: 'u', username: 'User', displayName: '', status: 'active', direct: false, groupAssigned: true, effective: true, preview: false, reason: 'group_assignment' };
 const page = { app, users: [user], total: 1, limit: 25, offset: 0, losingAccess: 1, gainingAccess: 2 };
 expect(parseAppAccessPage(page).items[0].effective).toBe(true);
 expect(parseAppAccessPage(page).gainingAccess).toBe(2);
 expect(() => parseAppAccessPage({ ...page, users: [{ ...user, effective: 'yes' }] })).toThrow();
 expect(() => parseAppAccessPage({ ...page, users: [{ ...user, reason: 'unknown' }] })).toThrow();
 expect(() => parseAppAccessPage({ ...page, losingAccess: -1 })).toThrow();
});

it('preserves a successful login when its authorization must restart', () => {
  const result = parseAuthStep({ success: true, user, restartAuthorization: true });
  expect(result.success).toBe(true);
  expect(result.user?.id).toBe(user.id);
  expect(result.restartAuthorization).toBe(true);
});


describe('authentication policy boundary', () => {
 const record = { id: 'app', revision: 1, authenticationRevision: 1, roleRevision: 0, legacyRoleClaim: true, requestable: false, groupsClaim: false, accessMode: 'assigned_only', enabled: true, clientId: 'client', clientName: 'Example', launcherId: '', launcherName: '', systemId: '', systemName: '' };
 it('rejects invalid server policy before displaying editable controls', () => {
  for (const authentication of [null, {}, { mode: 'max_age', primaryMaxAge: 0, factor: 'mfa', factorMaxAge: 0, refreshIdle: 0, refreshLifetime: 0 }, { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 60 }, { mode: 'reuse', primaryMaxAge: 0, factor: 'passkey', factorMaxAge: -1 }]) {
   expect(() => parseAppRecordPage({ records: [{ ...record, authentication }], total: 1, limit: 25, offset: 0 })).toThrow();
  }
 });
 it('accepts refresh lifetimes only within the server bounds', () => {
  const base = { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 0 };
  const page = (refreshIdle: number, refreshLifetime: number) => parseAppRecordPage({ records: [{ ...record, authentication: { ...base, refreshIdle, refreshLifetime } }], total: 1, limit: 25, offset: 0 });
  expect(page(3600, 86400).items[0].authentication.refreshLifetime).toBe(86400);
  for (const [idle, lifetime] of [[60, 3600], [3600, 30 * 86400], [7200, 3600], [0, 3600], [3600, 0]]) {
   expect(() => page(idle, lifetime)).toThrow();
  }
 });
});


describe('enrollment status boundary', () => {
  const enrollment = { required: true, allowedMethods: ['totp'], deadline: 1800000000, enrolled: false, restricted: true };
  it('preserves the server restriction and deadline', () => {
    expect(parseMe({ ...user, enrollment }).enrollment).toEqual(enrollment);
  });
  it.each([
    { restricted: 'false' }, { restricted: null }, { allowedMethods: [] },
    { allowedMethods: ['recovery'] }, { allowedMethods: ['totp', 'totp'] },
    { deadline: -1 }, { deadline: '1800000000' },
  ])('rejects malformed security state %p', invalid => {
    expect(() => parseMe({ ...user, enrollment: { ...enrollment, ...invalid } })).toThrow();
  });
});


describe('pairing expiry', () => {
  it('reads the server ISO timestamp without resetting the countdown to epoch zero', () => {
    expect(parsePairingToken({pairingToken:'test', expiresAt:'2026-09-06T01:00:00Z'}).expiresAt).toBe(Date.parse('2026-09-06T01:00:00Z'));
  });
  it.each([undefined, '', 'invalid'])('rejects an invalid expiry %p', expiresAt => {
    expect(() => parsePairingToken({pairingToken:'test', expiresAt})).toThrow();
  });
});

describe('group enrollment policies', () => {
  it('accepts a stable group scope', () => {
    expect(parseEnrollmentPolicies({policies:[{scope:'org:o1',required:true,allowedMethods:['totp'],graceSeconds:3600,revision:2}]} )[0].scope).toBe('org:o1');
    expect(parseEnrollmentPolicies({policies:[{scope:'group:g1',required:true,allowedMethods:['totp'],graceSeconds:3600,revision:2}]} )[0].scope).toBe('group:g1');
  });
  it.each(['org:', 'group:', 'group', 'group:'+'x'.repeat(513)])('rejects invalid scope %p', scope => {
    expect(() => parseEnrollmentPolicies({policies:[{scope,required:true,allowedMethods:['totp'],graceSeconds:0,revision:1}]})).toThrow();
  });
});

describe('provisioning state', () => {
  const row = { userId: 'u1', username: 'ada', displayName: 'Ada', desired: true, recorded: true, acknowledged: false, observed: 'present_active',
    observedAt: '2026-09-06T00:00:00Z', revision: 3, blocked: false, lastEvent: { type: 'user.updated', status: 'pending', attempts: 2, nextAttemptAt: '2026-09-06T01:00:00Z', updatedAt: '2026-09-06T00:30:00Z' } };
  const page = { users: [row], total: 1, limit: 25, offset: 0 };
  it('reads a provisioning row and tolerates absent optional fields', () => {
    expect(parseProvisioningPage(page).items[0]).toEqual(row);
    const bare = parseProvisioningPage({ ...page, users: [{ ...row, observed: '', observedAt: undefined, lastEvent: undefined }] }).items[0];
    expect(bare.observed).toBe('');
    expect(bare.lastEvent).toBeUndefined();
  });
  it('refuses an unknown observed state or malformed last event', () => {
    expect(() => parseProvisioningPage({ ...page, users: [{ ...row, observed: 'present' }] })).toThrow(/observed/);
    expect(() => parseProvisioningPage({ ...page, users: [{ ...row, desired: 'yes' }] })).toThrow(/desired/);
    expect(() => parseProvisioningPage({ ...page, users: [{ ...row, lastEvent: { ...row.lastEvent, status: 'retrying' } }] })).toThrow(/status/);
  });
});

describe('reconcile jobs', () => {
  const result = { supported: true, complete: true, repaired: false, listedUsers: 10, unrelated: 2, missingCount: 1, staleCount: 0, orphanedCount: 1,
    missing: [{ id: 'u1', username: 'ada', reason: 'not listed' }], stale: [], orphaned: [{ id: 'r9', reason: 'managed account without access' }], groupsRequeued: 0, groupsOrphaned: 0 };
  const job = { id: 'j1', systemId: 's1', kind: 'preview', status: 'done', requestedBy: 'admin', attempts: 1, createdAt: '2026-09-06T00:00:00Z', finishedAt: '2026-09-06T00:01:00Z', result };
  it('reads a finished job with its drift report', () => {
    expect(parseReconcileJobs({ jobs: [job] })[0]).toEqual(job);
  });
  it('accepts a queued job with no result and an empty list', () => {
    expect(parseReconcileJobs({ jobs: [{ ...job, status: 'queued', finishedAt: undefined, result: undefined }] })[0].result).toBeUndefined();
    expect(parseReconcileJobs({})).toEqual([]);
  });
  it('refuses unknown status or kind and malformed reports', () => {
    expect(() => parseReconcileJobs({ jobs: [{ ...job, status: 'cancelled' }] })).toThrow(/status/);
    expect(() => parseReconcileJobs({ jobs: [{ ...job, kind: 'audit' }] })).toThrow(/kind/);
    expect(() => parseReconcileJobs({ jobs: [{ ...job, result: { ...result, missingCount: -1 } }] })).toThrow(/missingCount/);
    expect(() => parseReconcileJobs({ jobs: [{ ...job, result: { ...result, missing: [{ reason: 'x' }] } }] })).toThrow(/id/);
  });
});

describe('parseSessionInventory', () => {
  const session = {
    id: 's1', current: true, ipAddress: '10.0.0.1', userAgent: 'Firefox', factorMethod: 'totp',
    createdAt: '2026-09-12T10:00:00Z', lastActiveAt: '2026-09-12T11:00:00Z', expiresAt: '2026-09-13T10:00:00Z',
  };
  const app = { clientId: 'kynotes', clientName: 'KyNotes', tokens: 2, issuedAt: '2026-09-12T10:00:00Z', expiresAt: '2026-09-12T10:15:00Z' };

  it('reads sessions and app grants', () => {
    const inv = parseSessionInventory({ sessions: [session], apps: [app] });
    expect(inv.sessions[0]?.current).toBe(true);
    expect(inv.apps[0]?.tokens).toBe(2);
  });

  // "current" decides which row gets the sign-out-everywhere-else treatment; a missing flag
  // must read as not current, never as current.
  it('treats a missing current flag as another session', () => {
    const { current: _omitted, ...rest } = session;
    expect(parseSessionInventory({ sessions: [rest], apps: [] }).sessions[0]?.current).toBe(false);
  });

  it('rejects a session without an id', () => {
    expect(() => parseSessionInventory({ sessions: [{ ...session, id: 1 }], apps: [] })).toThrow();
  });
});

describe('parseOAuthClients', () => {
  it('reads post-logout redirect URIs and defaults them to none', () => {
    const base = { id: 'app', clientName: 'App', clientType: 'public', redirectUrisJson: '["https://a/cb"]', allowedScopesJson: '["openid"]' };
    expect(parseOAuthClients({ clients: [{ ...base, postLogoutRedirectUrisJson: '["https://a/bye"]' }] })[0]?.postLogoutRedirectUris).toEqual(['https://a/bye']);
    expect(parseOAuthClients({ clients: [base] })[0]?.postLogoutRedirectUris).toEqual([]);
  });
});

describe('parseSessionInventory logouts', () => {
  const logout = { id: 'd1', clientId: 'kynotes', clientName: 'KyNotes', status: 'queued', attempts: 2, lastError: '503', nextAttemptAt: '2026-09-13T10:00:00Z', updatedAt: '2026-09-13T09:59:00Z' };

  it('reads back-channel logout deliveries', () => {
    const inv = parseSessionInventory({ sessions: [], apps: [], logouts: [logout] });
    expect(inv.logouts[0]?.status).toBe('queued');
    expect(inv.logouts[0]?.attempts).toBe(2);
    expect(inv.logouts[0]?.waiting).toBe(false);
    expect(parseSessionInventory({ logouts: [{ ...logout, waiting: true }] }).logouts[0]?.waiting).toBe(true);
  });

  it('defaults to no deliveries for an older server', () => {
    expect(parseSessionInventory({ sessions: [], apps: [] }).logouts).toEqual([]);
  });

  // A delivery state the UI does not understand must not be shown as delivered.
  it('refuses an unknown delivery status', () => {
    expect(() => parseSessionInventory({ sessions: [], apps: [], logouts: [{ ...logout, status: 'done' }] })).toThrow();
  });
});

describe('parseOAuthClients backchannel', () => {
  it('reads the back-channel logout URI when present', () => {
    const base = { id: 'app', clientName: 'App', clientType: 'public', redirectUrisJson: '[]', allowedScopesJson: '[]' };
    expect(parseOAuthClients({ clients: [{ ...base, backchannelLogoutUri: 'https://a/bc' }] })[0]?.backchannelLogoutUri).toBe('https://a/bc');
    expect(parseOAuthClients({ clients: [base] })[0]?.backchannelLogoutUri).toBeUndefined();
  });
});

describe('parseOffboarding', () => {
  const target = { systemId: 'notes', systemName: 'KyNotes', systemType: 'scim', systemStatus: 'active', revision: 2, recorded: true, acknowledged: true, verified: false, contradicted: false, blocked: false, observed: '', lastEvent: { type: 'user.deleted', status: 'delivered', attempts: 1, updatedAt: '2026-09-13T10:00:00Z' } };
  const logout = { id: 'd1', clientId: 'kynotes', clientName: 'KyNotes', status: 'queued', attempts: 0, lastError: '', nextAttemptAt: '2026-09-13T10:00:00Z', updatedAt: '2026-09-13T09:59:00Z' };
  const body = { userId: 'u1', active: false, deleted: true, acknowledged: false, verified: false, targets: [target], logouts: [logout] };

  it('reads targets, sign-out deliveries and the completion flags', () => {
    const off = parseOffboarding(body);
    expect(off.deleted).toBe(true);
    expect(off.logouts[0]?.status).toBe('queued');
    expect(off.targets[0]?.lastEvent?.type).toBe('user.deleted');
    expect(off.verified).toBe(false);
    expect(off.logoutsGivenUp).toEqual([]);
    const given = { app: 'KyNotes', count: 2, at: '2026-12-13T10:00:00Z' };
    expect(parseOffboarding({ ...body, logoutsGivenUp: [given] }).logoutsGivenUp).toEqual([given]);
  });

  // A completion flag the server did not send must not read as complete.
  it('requires explicit completion flags', () => {
    expect(() => parseOffboarding({ ...body, verified: undefined })).toThrow();
    expect(() => parseOffboarding({ ...body, targets: [{ ...target, observed: 'gone' }] })).toThrow();
    expect(() => parseOffboarding({ ...body, targets: [{ ...target, contradicted: undefined }] })).toThrow();
  });
});

describe('onboarding parsers', () => {
  it('reads pending accounts and account links', () => {
    expect(parseUser({ id: 'u', username: 'x', role: 'user', status: 'disabled', pending: true }).pending).toBe(true);
    expect(parseUser({ id: 'u', username: 'x', role: 'user', status: 'active' }).pending).toBe(false);
    const link = parseAccountLink({ kind: 'activation', delivery: 'manual', link: 'https://id/activate?token=t', expiresAt: '2026-09-14T10:00:00Z' });
    expect(link.link).toContain('token=t');
    expect(link.queued).toBe(false);
    expect(parseAccountLink({ kind: 'reset', delivery: 'email', queued: true, expiresAt: '2026-09-14T10:00:00Z' }).queued).toBe(true);
    expect(() => parseAccountLink({ kind: 'magic', delivery: 'manual', expiresAt: 'x' })).toThrow();
  });

  it('reads mail settings without ever expecting a password', () => {
    const m = parseMailSettings({ host: 'smtp', port: 465, username: 'u', from: 'a@b.test', security: 'tls', hasPassword: true, configured: true });
    expect(m.hasPassword).toBe(true);
    expect('password' in m).toBe(false);
    expect(() => parseMailSettings({ host: 'smtp', port: 25, from: 'a@b.test', security: 'none', hasPassword: false, configured: true })).toThrow();
  });
});

describe('inbound SCIM parsers', () => {
  it('reads connectors with their tokens and never expects a raw token in listings', () => {
    const page = parseSCIMConnectors({ endpoint: 'https://id/scim/v2', connectors: [{ id: 'c1', name: 'Up', status: 'active', createdAt: '2026-09-13T10:00:00Z', users: 2, groups: 0, tokens: [{ id: 't1', scope: 'write', createdAt: '2026-09-13T10:00:00Z', revokedAt: '2026-09-13T11:00:00Z' }] }] });
    expect(page.connectors[0]?.tokens[0]?.revokedAt).toBeDefined();
    expect(page.connectors[0]?.users).toBe(2);
    expect(page.connectors[0]?.groups).toBe(0);
    expect(() => parseSCIMConnectors({ connectors: [{ id: 'c1', name: 'Up', status: 'weird', createdAt: 'x', users: 0, tokens: [] }] })).toThrow();
  });

  it('requires the raw value on a freshly issued token', () => {
    expect(parseSCIMToken({ id: 't1', scope: 'read', createdAt: 'x', token: 'scim_abc' }).token).toBe('scim_abc');
    expect(() => parseSCIMToken({ id: 't1', scope: 'read', createdAt: 'x' })).toThrow();
  });

  it('marks upstream-owned users', () => {
    expect(parseUser({ id: 'u', username: 'x', role: 'user', status: 'disabled', sourceConnectorId: 'c1', externalId: 'e1', locallyDisabled: true }).locallyDisabled).toBe(true);
    expect(parseUser({ id: 'u', username: 'x', role: 'user', status: 'active', emailUnsettled: true }).emailUnsettled).toBe(true);
  });
});

describe('parseAppRolesPage', () => {
  const app = { id: 'a1', revision: 3, authentication: { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 0, refreshIdle: 0, refreshLifetime: 0 }, authenticationRevision: 1, roleRevision: 2, legacyRoleClaim: false, requestable: false, groupsClaim: true,
    accessMode: 'assigned_only', enabled: true, clientId: 'c', clientName: 'C', launcherId: '', launcherName: '', systemId: '', systemName: '' };
  it('reads roles with their mappings and the claim settings', () => {
    const page = parseAppRolesPage({ app, roles: [{ id: 'r', appId: 'a1', name: 'billing.admin', description: '', createdAt: 'x', users: [{ id: 'u', name: 'ada' }], groups: [] }] });
    expect(page.roles[0]?.users[0]?.name).toBe('ada');
    expect(page.app.groupsClaim).toBe(true);
    expect(() => parseAppRolesPage({ app: { ...app, legacyRoleClaim: 'yes' }, roles: [] })).toThrow();
  });
});

describe('parseAccessRequest', () => {
  const request = { id: 'r1', appId: 'a1', appName: 'Billing', userId: 'u1', username: 'ada', reason: 'quarter close', durationSeconds: 3600, status: 'pending', createdAt: '2026-06-01T07:30:00Z', expiresAt: '2026-06-15T07:30:00Z' };
  it('reads a request and its optional decision', () => {
    expect(parseAccessRequest(request).status).toBe('pending');
    expect(parseAccessRequest({ ...request, status: 'approved', decidedAt: '2026-06-02T07:30:00Z', decisionNote: 'ok' }).decisionNote).toBe('ok');
  });
  it.each(['granted', '', undefined])('refuses the unknown status %p rather than showing it as pending', (status) => {
    expect(() => parseAccessRequest({ ...request, status })).toThrow(/status/);
  });
});

describe('parseAlert', () => {
  const alert = { id: 'al1', rule: 'recovery_use', key: 'u1', severity: 'warning', title: 'Recovery used for ada', summary: 'A recovery code was used to sign in as ada.', status: 'open', count: 2, firstSeen: '2026-06-01T07:30:00Z', lastSeen: '2026-06-01T07:31:00Z', delivery: { pending: 1, delivered: 0, failed: 0, skipped: 0, lastError: '' } };
  it('reads an alert, its delivery summary and the acknowledgement', () => {
    expect(parseAlert(alert).delivery.pending).toBe(1);
    expect(parseAlert({ ...alert, status: 'acknowledged', acknowledgedBy: 'root', acknowledgedAt: '2026-06-01T08:00:00Z' }).acknowledgedBy).toBe('root');
    expect(parseAlertPage({ alerts: [alert], total: 1, limit: 50, offset: 0 }).items).toHaveLength(1);
    expect(parseAlertSettings({ loginFailureThreshold: 10, loginFailureWindowSeconds: 600, loginSprayAccounts: 20, loginSprayWindowSeconds: 600, recipients: [{ id: 'u1', username: 'root' }] }).recipients[0]?.username).toBe('root');
  });
  it.each(['closed', '', undefined])('refuses the unknown status %p', (status) => {
    expect(() => parseAlert({ ...alert, status })).toThrow(/status/);
  });
  it('refuses a missing delivery summary or a bad severity', () => {
    expect(() => parseAlert({ ...alert, delivery: undefined })).toThrow(/delivery/);
    expect(() => parseAlert({ ...alert, severity: 'fatal' })).toThrow(/severity/);
    expect(() => parseAlertSettings({ loginFailureThreshold: -1, loginFailureWindowSeconds: 600, loginSprayAccounts: 20, loginSprayWindowSeconds: 600, recipients: [] })).toThrow();
  });
});

describe('parseAccessExplanation', () => {
  const explanation = { appId: 'a', appName: 'Billing', userId: 'u', username: 'ada', allowed: false, reason: 'grants_expired', accessMode: 'assigned_only', appEnabled: true, clientEnabled: true, userStatus: 'active',
    grants: [{ kind: 'direct', expiresAt: '2026-06-01T07:30:00Z', live: false }], roles: [], authentication: { mode: 'reuse', primaryMaxAge: 0, factor: 'password', factorMaxAge: 0, refreshIdle: 0, refreshLifetime: 0 }, revision: 3, authenticationRevision: 1, roleRevision: 0, requestable: true };
  it('reads a denial with its lapsed grant', () => {
    const e = parseAccessExplanation({ explanation });
    expect(e.allowed).toBe(false);
    expect(e.grants[0].live).toBe(false);
  });
  it('refuses a verdict it cannot trust rather than showing access as allowed', () => {
    expect(() => parseAccessExplanation({ explanation: { ...explanation, allowed: 'yes' } })).toThrow(/allowed/);
    expect(() => parseAccessExplanation({ explanation: { ...explanation, grants: [{ kind: 'magic', live: true }] } })).toThrow(/kind/);
  });
});

describe('parseDevice', () => {
  const dev = { id: 'd1', isMfaApprover: true, createdAt: '2026-01-01T00:00:00Z' };

  it('reads canSignOn and treats a missing flag as off', () => {
    expect(parseDevice({ ...dev, canSignOn: true }).canSignOn).toBe(true);
    expect(parseDevice(dev).canSignOn).toBe(false);
  });

  it('reads the attestation grade and boot state, defaulting to the least trusted', () => {
    const d = parseDevice({ ...dev, attestedLevel: 'strongbox', bootState: 'locked-verified' });
    expect(d.attestedLevel).toBe('strongbox');
    expect(d.bootState).toBe('locked-verified');
    expect(parseDevice({ ...dev, attestedLevel: 'tee' }).attestedLevel).toBe('tee');
    expect(parseDevice({ ...dev, attestedLevel: 'appattest' }).attestedLevel).toBe('appattest');
    expect(parseDevice(dev).attestedLevel).toBe('none');
    expect(parseDevice(dev).bootState).toBe('unknown');
    expect(parseDevice({ ...dev, attestedLevel: 'platinum' }).attestedLevel).toBe('none');
  });
});

describe('parseAttestationSettings', () => {
  it('reads the locked-bootloader flag and refuses a non-boolean', () => {
    expect(parseAttestationSettings({ requireLockedBootloader: true }).requireLockedBootloader).toBe(true);
    expect(() => parseAttestationSettings({ requireLockedBootloader: 'yes' })).toThrow();
  });
});

describe('session limits boundary', () => {
 it('accepts only limits inside the server bounds', () => {
  expect(parseSessionLimits({ absolute: 86400, idle: 28800 })).toEqual({ absolute: 86400, idle: 28800 });
  for (const bad of [{ absolute: 60, idle: 60 }, { absolute: 2592000, idle: 3600 }, { absolute: 3600, idle: 60 }, { absolute: 3600, idle: 7200 }, { absolute: 3600 }]) {
   expect(() => parseSessionLimits(bad)).toThrow();
  }
 });
});

describe('parseFailingDeliveries', () => {
  it('reads retrying and given-up rows and refuses an unknown state', () => {
    const rows = parseFailingDeliveries([
      { userId: 'u1', eventType: 'user.updated', status: 'pending', attempts: 9, lastError: 'SCIM HTTP 503', nextAttemptAt: '2026-10-22T10:00:00Z' },
      { userId: 'u2', eventType: 'user.created', status: 'failed', attempts: 5, lastError: 'x' },
    ]);
    expect(rows.map(r => [r.status, r.attempts, r.nextAttemptAt])).toEqual([['pending', 9, '2026-10-22T10:00:00Z'], ['failed', 5, undefined]]);
    expect(() => parseFailingDeliveries([{ userId: 'u', eventType: 'e', status: 'delivered', attempts: 1, lastError: '' }])).toThrow();
    expect(() => parseFailingDeliveries({})).toThrow();
  });
  it('reads the receiver answer', () => {
    const [row] = parseFailingDeliveries([{ userId: 'u', eventType: 'user.updated', status: 'pending', attempts: 3, lastError: 'receiver answered HTTP 422', httpStatus: 422, errorBody: 'last admin', refusedAt: '2026-12-02T04:56:00Z' }]);
    expect([row.httpStatus, row.errorBody, row.refusedAt]).toEqual([422, 'last admin', '2026-12-02T04:56:00Z']);
  });
});

describe('parseRefusedRemovals', () => {
  it('reads tasks and refuses a malformed status', () => {
    const task = { systemId: 's', systemName: 'Mail', userId: 'u', username: 'admin', eventType: 'user.updated', httpStatus: 422, errorBody: '', attempts: 224, firstSeenAt: '2026-12-02T04:56:00Z', lastAttemptAt: '2026-12-06T19:00:00Z' };
    expect(parseRefusedRemovals([task])).toEqual([task]);
    expect(() => parseRefusedRemovals([{ ...task, httpStatus: '422' }])).toThrow();
    expect(() => parseRefusedRemovals({})).toThrow();
  });
});

it('parses proxy apps and refuses a malformed edge secret', () => {
  const app = { id: 'card', appId: 'app', name: 'Grafana', host: 'grafana.example.com', loginHeader: 'X-WEBAUTH-USER', bypass: ['/public'], sessionSeconds: 43200 };
  expect(parseProxyApps({ proxyApps: [app] })).toEqual([app]);
  expect(() => parseProxyApps({})).toThrow();
  expect(parseEdgeSecret({ edgeSecret: 'a'.repeat(64) })).toBe('a'.repeat(64));
  expect(() => parseEdgeSecret({ edgeSecret: '<script>' })).toThrow();
});

it('names the remote ID of a read-back only when the server does', () => {
  expect(parseSyncReadBack({ state: 'present', remoteId: 'r-1' })).toMatch(/^Matching remote user r-1 was observed\./);
  expect(parseSyncReadBack({ state: 'present' })).toMatch(/^A matching remote user was observed\./);
  expect(() => parseSyncReadBack({ state: 'present', remoteId: 7 })).toThrow();
});
