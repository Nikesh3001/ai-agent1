import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ADMIN_ROLE_PRESETS,
  EMPTY_ADMIN_PERMISSIONS,
  FULL_ADMIN_PERMISSIONS,
  SUPER_ADMIN_EMAIL,
  canDeleteTargetUser,
  canRevokeAdminRole,
  canSuspendTargetUser,
  canUpdateAdminRole,
  escapeCsvCell,
  exportAuditLogsToCsv,
  exportUsersToCsv,
  filterAdminUsers,
  filterAuditLogs,
  formatAdminActionLabel,
  formatRoleLabel,
  getAuditCategory,
  hasAdminPermission,
  isSuperAdminEmail,
  isValidEmailAddress,
  isValidFirestoreId,
  normalizeDelegatedRoleId,
  normalizePermissions,
  sanitizeAdminNote,
  sanitizePlatformSettings,
  summarizePermissions,
  type AdminAuditFilterRow,
  type AdminControlRow,
  type AdminDirectoryRow,
} from './adminPolicy.ts';

const SAMPLE_USERS: AdminDirectoryRow[] = [
  {
    uid: 'admin-1',
    displayName: 'Nikesh',
    email: SUPER_ADMIN_EMAIL,
    provider: 'google.com',
    emailVerified: true,
    createdAtMs: 1_700_000_000_000,
    lastLoginAtMs: 1_700_000_100_000,
  },
  {
    uid: 'user-2',
    displayName: 'Alice',
    email: 'alice@example.com',
    provider: 'password',
    emailVerified: true,
    createdAtMs: 1_700_000_010_000,
    lastLoginAtMs: 1_700_000_090_000,
  },
  {
    uid: 'user-3',
    displayName: '=CMD("calc")',
    email: 'unverified@example.com',
    provider: 'password',
    emailVerified: false,
    createdAtMs: 1_700_000_020_000,
    lastLoginAtMs: 1_700_000_080_000,
  },
];

const SAMPLE_CONTROLS: Record<string, AdminControlRow> = {
  'user-2': {
    uid: 'user-2',
    targetEmail: 'alice@example.com',
    suspended: true,
    note: 'Abuse review',
    updatedBy: SUPER_ADMIN_EMAIL,
    updatedAtMs: 1_700_000_095_000,
  },
};

describe('adminPolicy', () => {
  it('validates Firestore IDs and email addresses strictly', () => {
    assert.equal(isValidFirestoreId('abc_123-XYZ'), true);
    assert.equal(isValidFirestoreId('../evil'), false);
    assert.equal(isValidFirestoreId('a/b'), false);
    assert.equal(isValidFirestoreId(''), false);
    assert.equal(isValidFirestoreId('x'.repeat(129)), false);
    assert.equal(isValidEmailAddress('user@example.com'), true);
    assert.equal(isValidEmailAddress('not-an-email'), false);
  });

  it('recognizes the primary super admin case-insensitively', () => {
    assert.equal(isSuperAdminEmail('  NIKESHREDDY3001@GMAIL.COM '), true);
    assert.equal(isSuperAdminEmail('other@gmail.com'), false);
    assert.equal(isSuperAdminEmail(null), false);
  });

  it('blocks deleting self or the primary super admin', () => {
    assert.equal(
      canDeleteTargetUser({ actorUid: 'admin-1', targetUid: 'admin-1', targetEmail: 'other@x.com' }).allowed,
      false
    );
    assert.equal(
      canDeleteTargetUser({ actorUid: 'delegated-2', targetUid: 'admin-1', targetEmail: SUPER_ADMIN_EMAIL }).allowed,
      false
    );
    assert.equal(
      canDeleteTargetUser({ actorUid: 'admin-1', targetUid: 'user-2', targetEmail: 'alice@example.com' }).allowed,
      true
    );
  });

  it('blocks suspending self or the primary super admin', () => {
    assert.equal(
      canSuspendTargetUser({ actorUid: 'admin-1', targetUid: 'admin-1', targetEmail: 'other@x.com' }).allowed,
      false
    );
    assert.equal(
      canSuspendTargetUser({ actorUid: 'delegated-2', targetUid: 'admin-1', targetEmail: SUPER_ADMIN_EMAIL }).allowed,
      false
    );
    assert.equal(
      canSuspendTargetUser({ actorUid: 'admin-1', targetUid: 'user-2', targetEmail: 'alice@example.com' }).allowed,
      true
    );
  });

  it('restricts revoking admin roles to the super admin and protects super admin itself', () => {
    assert.equal(
      canRevokeAdminRole({ actorEmail: 'delegated@example.com', targetUid: 'u-5', targetEmail: 'x@example.com' }).allowed,
      false
    );
    assert.equal(
      canRevokeAdminRole({ actorEmail: SUPER_ADMIN_EMAIL, targetUid: 'admin-1', targetEmail: SUPER_ADMIN_EMAIL }).allowed,
      false
    );
    assert.equal(
      canRevokeAdminRole({ actorEmail: SUPER_ADMIN_EMAIL, targetUid: 'u-5', targetEmail: 'x@example.com' }).allowed,
      true
    );
  });

  it('sanitizes admin notes and platform settings safely within bounds', () => {
    assert.equal(sanitizeAdminNote('  hello\u0000world  ', 10), 'helloworld');
    const clamped = sanitizePlatformSettings({
      signupsEnabled: false,
      maintenanceMode: true,
      maintenanceMessage: 'x'.repeat(500),
      defaultDailyTokens: 500_000,
      defaultMonthlyTokens: 20_000,
    });
    assert.equal(clamped.signupsEnabled, false);
    assert.equal(clamped.maintenanceMode, true);
    assert.equal(clamped.maintenanceMessage.length, 300);
    assert.equal(clamped.defaultDailyTokens, 500_000);
    assert.equal(clamped.defaultMonthlyTokens, 500_000);
  });

  it('filters users by search query and status category', () => {
    const admins = new Set<string>(['user-2']);
    assert.equal(filterAdminUsers(SAMPLE_USERS, SAMPLE_CONTROLS, admins, '', 'all').length, 3);
    assert.equal(filterAdminUsers(SAMPLE_USERS, SAMPLE_CONTROLS, admins, '', 'verified').length, 2);
    assert.equal(filterAdminUsers(SAMPLE_USERS, SAMPLE_CONTROLS, admins, '', 'unverified').length, 1);
    assert.equal(filterAdminUsers(SAMPLE_USERS, SAMPLE_CONTROLS, admins, '', 'suspended').length, 1);
    assert.equal(filterAdminUsers(SAMPLE_USERS, SAMPLE_CONTROLS, admins, '', 'admins').length, 2);
    assert.deepEqual(
      filterAdminUsers(SAMPLE_USERS, SAMPLE_CONTROLS, admins, 'alice', 'all').map((u) => u.uid),
      ['user-2']
    );
  });

  it('neutralizes CSV formula injection in exported rows', () => {
    assert.equal(escapeCsvCell('=1+1'), '"\'=1+1"');
    assert.equal(escapeCsvCell('+SUM(A1:A2)'), '"\'+SUM(A1:A2)"');
    assert.equal(escapeCsvCell('@evil'), '"\'@evil"');
    assert.equal(escapeCsvCell('Alice "A"'), '"Alice ""A"""');

    const csv = exportUsersToCsv(SAMPLE_USERS, SAMPLE_CONTROLS, new Set());
    assert.ok(csv.includes('"\'=CMD(""calc"")"'));
    assert.ok(csv.includes('"Super Admin"'));
    assert.ok(csv.includes('"Suspended"'));
    assert.equal(formatAdminActionLabel('USER_DELETED'), 'Deleted Directory Record');
    assert.equal(formatAdminActionLabel('ADMIN_ROLE_UPDATED'), 'Updated Role Permissions');
  });

  it('normalizes granular role IDs and permissions fail-closed', () => {
    assert.equal(normalizeDelegatedRoleId('moderator'), 'moderator');
    assert.equal(normalizeDelegatedRoleId('super_admin'), 'custom');
    assert.equal(normalizeDelegatedRoleId('bogus'), 'custom');
    assert.deepEqual(normalizePermissions(null), EMPTY_ADMIN_PERMISSIONS);
    assert.deepEqual(
      normalizePermissions({ viewUsers: true, deleteUsers: false }),
      {
        viewUsers: true,
        suspendUsers: false,
        deleteUsers: false,
        manageSettings: false,
        viewAudit: false,
      }
    );
  });

  it('enforces granular permissions per role profile and keeps Super Admin unrestricted', () => {
    const superProfile = {
      isSuperAdmin: true,
      isAdmin: true,
      role: 'super_admin' as const,
      permissions: { ...FULL_ADMIN_PERMISSIONS },
    };
    assert.equal(hasAdminPermission(superProfile, 'deleteUsers'), true);

    const auditorProfile = {
      isSuperAdmin: false,
      isAdmin: true,
      role: 'auditor' as const,
      permissions: { ...ADMIN_ROLE_PRESETS.auditor.permissions },
    };
    assert.equal(hasAdminPermission(auditorProfile, 'viewAudit'), true);
    assert.equal(hasAdminPermission(auditorProfile, 'viewUsers'), false);
    assert.equal(hasAdminPermission(auditorProfile, 'deleteUsers'), false);
    assert.equal(hasAdminPermission(auditorProfile, 'manageSettings'), false);

    const legacyProfile = {
      isSuperAdmin: false,
      isAdmin: true,
      role: 'custom' as const,
      permissions: { ...EMPTY_ADMIN_PERMISSIONS },
      isLegacyRole: true,
    };
    assert.equal(hasAdminPermission(legacyProfile, 'viewUsers'), false);
    assert.equal(hasAdminPermission(legacyProfile, 'viewAudit'), false);

    const nonAdmin = {
      isSuperAdmin: false,
      isAdmin: false,
      role: null,
      permissions: { ...FULL_ADMIN_PERMISSIONS },
    };
    assert.equal(hasAdminPermission(nonAdmin, 'viewUsers'), false);
    assert.equal(formatRoleLabel('operations'), 'Operations');
    assert.equal(formatRoleLabel('legacy'), 'Legacy Role');
    assert.equal(summarizePermissions(ADMIN_ROLE_PRESETS.auditor.permissions), 'View Audit Log');
  });

  it('guards role assignment updates to Super Admin with at least one permission', () => {
    assert.equal(
      canUpdateAdminRole({
        actorUid: 'u-2',
        actorEmail: 'delegated@example.com',
        targetUid: 'u-3',
        targetEmail: 'bob@example.com',
        permissions: { viewUsers: true },
      }).allowed,
      false
    );
    assert.equal(
      canUpdateAdminRole({
        actorUid: 'admin-1',
        actorEmail: SUPER_ADMIN_EMAIL,
        targetUid: 'admin-1',
        targetEmail: SUPER_ADMIN_EMAIL,
        permissions: { viewUsers: true },
      }).allowed,
      false
    );
    assert.equal(
      canUpdateAdminRole({
        actorUid: 'admin-1',
        actorEmail: SUPER_ADMIN_EMAIL,
        targetUid: 'u-3',
        targetEmail: 'bob@example.com',
        permissions: EMPTY_ADMIN_PERMISSIONS,
      }).allowed,
      false
    );
    assert.equal(
      canUpdateAdminRole({
        actorUid: 'admin-1',
        actorEmail: SUPER_ADMIN_EMAIL,
        targetUid: 'u-3',
        targetEmail: 'bob@example.com',
        permissions: ADMIN_ROLE_PRESETS.moderator.permissions,
      }).allowed,
      true
    );
  });

  it('filters audit logs by category, source, and query and exports safe CSV', () => {
    const sampleLogs: AdminAuditFilterRow[] = [
      {
        id: '1',
        actorEmail: SUPER_ADMIN_EMAIL,
        action: 'ADMIN_ROLE_UPDATED',
        targetUid: 'u-2',
        targetEmail: 'alice@example.com',
        details: '=HYPERLINK("http://evil")',
        source: 'firestore',
        createdAtMs: 1_700_000_200_000,
      },
      {
        id: '2',
        actorEmail: SUPER_ADMIN_EMAIL,
        action: 'SESSION_REVOKED',
        targetUid: 'u-3',
        targetEmail: 'bob@example.com',
        details: 'Revoked active tokens',
        source: 'server',
        createdAtMs: 1_700_000_100_000,
      },
      {
        id: '3',
        actorEmail: 'mod@example.com',
        action: 'USER_SUSPENDED',
        targetUid: 'u-4',
        targetEmail: 'spam@example.com',
        details: 'Spam review',
        source: 'firestore',
        createdAtMs: 1_700_000_050_000,
      },
    ];

    assert.equal(getAuditCategory('ADMIN_ROLE_UPDATED'), 'roles');
    assert.equal(getAuditCategory('SESSION_REVOKED'), 'sessions');
    assert.equal(getAuditCategory('USER_SUSPENDED'), 'moderation');
    assert.equal(filterAuditLogs(sampleLogs, { category: 'roles' }).length, 1);
    assert.equal(filterAuditLogs(sampleLogs, { source: 'server' }).length, 1);
    assert.deepEqual(
      filterAuditLogs(sampleLogs, { searchQuery: 'spam' }).map((l) => l.id),
      ['3']
    );

    const csv = exportAuditLogsToCsv(sampleLogs);
    assert.ok(csv.includes('"\'=HYPERLINK(""http://evil"")"'));
    assert.ok(csv.includes('"Updated Role Permissions"'));
    assert.ok(csv.includes('"Server"'));
  });
});
