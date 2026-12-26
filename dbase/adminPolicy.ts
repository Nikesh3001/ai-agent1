export const SUPER_ADMIN_EMAIL = 'nikeshreddy3001@gmail.com';

export type AdminUserFilter = 'all' | 'verified' | 'unverified' | 'suspended' | 'admins';

export type AdminRoleId =
  | 'super_admin'
  | 'moderator'
  | 'support'
  | 'operations'
  | 'auditor'
  | 'custom';

export type DelegatedAdminRoleId = Exclude<AdminRoleId, 'super_admin'>;

export type AdminPermissionKey =
  | 'viewUsers'
  | 'suspendUsers'
  | 'deleteUsers'
  | 'manageSettings'
  | 'viewAudit';

export interface AdminPermissions {
  viewUsers: boolean;
  suspendUsers: boolean;
  deleteUsers: boolean;
  manageSettings: boolean;
  viewAudit: boolean;
}

export const ALL_ADMIN_PERMISSION_KEYS: AdminPermissionKey[] = [
  'viewUsers',
  'suspendUsers',
  'deleteUsers',
  'manageSettings',
  'viewAudit',
];

export const ADMIN_PERMISSION_META: Record<
  AdminPermissionKey,
  { label: string; description: string; risk: 'low' | 'medium' | 'high' }
> = {
  viewUsers: {
    label: 'View Directory',
    description: 'List registered accounts, search users, and export user CSV.',
    risk: 'low',
  },
  suspendUsers: {
    label: 'Suspend & Notes',
    description: 'Suspend or restore non-admin accounts and edit internal moderation notes.',
    risk: 'medium',
  },
  deleteUsers: {
    label: 'Delete Records',
    description: 'Remove non-admin user directory entries and run unverified bulk cleanup.',
    risk: 'high',
  },
  manageSettings: {
    label: 'Platform Settings',
    description: 'Toggle new sign-ups, maintenance banner, and token reference targets.',
    risk: 'medium',
  },
  viewAudit: {
    label: 'View Audit Log',
    description: 'Inspect and export the immutable administrative audit trail.',
    risk: 'low',
  },
};

export const ADMIN_ROLE_PRESETS: Record<
  DelegatedAdminRoleId,
  { label: string; summary: string; permissions: AdminPermissions }
> = {
  moderator: {
    label: 'Moderator',
    summary: 'Review users, suspend abusive accounts, and inspect audit logs.',
    permissions: {
      viewUsers: true,
      suspendUsers: true,
      deleteUsers: false,
      manageSettings: false,
      viewAudit: true,
    },
  },
  support: {
    label: 'Support',
    summary: 'Read-only user directory access and audit visibility.',
    permissions: {
      viewUsers: true,
      suspendUsers: false,
      deleteUsers: false,
      manageSettings: false,
      viewAudit: true,
    },
  },
  operations: {
    label: 'Operations',
    summary: 'Manage maintenance banner, sign-ups, directory visibility, and audits.',
    permissions: {
      viewUsers: true,
      suspendUsers: false,
      deleteUsers: false,
      manageSettings: true,
      viewAudit: true,
    },
  },
  auditor: {
    label: 'Auditor',
    summary: 'Read-only access strictly to the immutable audit trail.',
    permissions: {
      viewUsers: false,
      suspendUsers: false,
      deleteUsers: false,
      manageSettings: false,
      viewAudit: true,
    },
  },
  custom: {
    label: 'Custom',
    summary: 'Pick an explicit least-privilege set of individual permissions.',
    permissions: {
      viewUsers: true,
      suspendUsers: false,
      deleteUsers: false,
      manageSettings: false,
      viewAudit: false,
    },
  },
};

export const FULL_ADMIN_PERMISSIONS: AdminPermissions = {
  viewUsers: true,
  suspendUsers: true,
  deleteUsers: true,
  manageSettings: true,
  viewAudit: true,
};

export const EMPTY_ADMIN_PERMISSIONS: AdminPermissions = {
  viewUsers: false,
  suspendUsers: false,
  deleteUsers: false,
  manageSettings: false,
  viewAudit: false,
};

export type AdminAuditCategory =
  | 'all'
  | 'roles'
  | 'moderation'
  | 'deletions'
  | 'sessions'
  | 'settings';

export type AdminActionType =
  | 'USER_DELETED'
  | 'BULK_UNVERIFIED_DELETED'
  | 'USER_SUSPENDED'
  | 'USER_RESTORED'
  | 'SESSION_REVOKED'
  | 'TOKENS_RESET'
  | 'ADMIN_GRANTED'
  | 'ADMIN_ROLE_UPDATED'
  | 'ADMIN_REVOKED'
  | 'SETTINGS_UPDATED';

export interface AdminRoleProfile {
  isSuperAdmin: boolean;
  isAdmin: boolean;
  role: AdminRoleId | null;
  permissions: AdminPermissions;
  isLegacyRole?: boolean;
}

export interface AdminAuditFilterRow {
  id: string;
  actorEmail: string;
  action: string;
  targetUid: string;
  targetEmail: string;
  details: string;
  source?: 'server' | 'firestore';
  createdAtMs: number;
}

export interface AdminDirectoryRow {
  uid: string;
  displayName: string;
  email: string;
  provider: 'google.com' | 'github.com' | 'password' | 'unknown';
  emailVerified: boolean;
  createdAtMs: number;
  lastLoginAtMs: number;
}

export interface AdminControlRow {
  uid: string;
  targetEmail: string;
  suspended: boolean;
  note: string;
  updatedBy: string;
  updatedAtMs: number;
}

export interface AdminPlatformSettingsInput {
  signupsEnabled: boolean;
  maintenanceMode: boolean;
  maintenanceMessage: string;
  defaultDailyTokens: number;
  defaultMonthlyTokens: number;
}

export interface AdminActionGuardResult {
  allowed: boolean;
  reason?: string;
}

const VALID_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

export function isValidFirestoreId(raw: unknown): raw is string {
  return typeof raw === 'string' && VALID_ID_RE.test(raw.trim());
}

export function normalizeEmail(email: string | null | undefined): string {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

export function isSuperAdminEmail(email: string | null | undefined): boolean {
  return normalizeEmail(email) === SUPER_ADMIN_EMAIL;
}

export function isValidEmailAddress(raw: unknown): boolean {
  if (typeof raw !== 'string') return false;
  const email = raw.trim();
  if (email.length < 3 || email.length > 254) return false;
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

export function canDeleteTargetUser(params: {
  actorUid: string;
  actorEmail?: string | null;
  targetUid: string;
  targetEmail?: string | null;
}): AdminActionGuardResult {
  if (!isValidFirestoreId(params.targetUid)) {
    return { allowed: false, reason: 'Invalid user ID format.' };
  }
  if (params.actorUid && params.actorUid === params.targetUid) {
    return { allowed: false, reason: 'You cannot delete your own active admin record.' };
  }
  if (isSuperAdminEmail(params.targetEmail)) {
    return { allowed: false, reason: 'The primary Super Admin account is permanently protected.' };
  }
  return { allowed: true };
}

export function canSuspendTargetUser(params: {
  actorUid: string;
  actorEmail?: string | null;
  targetUid: string;
  targetEmail?: string | null;
}): AdminActionGuardResult {
  if (!isValidFirestoreId(params.targetUid)) {
    return { allowed: false, reason: 'Invalid user ID format.' };
  }
  if (params.actorUid && params.actorUid === params.targetUid) {
    return { allowed: false, reason: 'You cannot suspend your own active admin account.' };
  }
  if (isSuperAdminEmail(params.targetEmail)) {
    return { allowed: false, reason: 'The primary Super Admin account cannot be suspended.' };
  }
  return { allowed: true };
}

export function canRevokeAdminRole(params: {
  actorEmail?: string | null;
  targetUid: string;
  targetEmail?: string | null;
}): AdminActionGuardResult {
  if (!isSuperAdminEmail(params.actorEmail)) {
    return { allowed: false, reason: 'Only the primary Super Admin can revoke admin roles.' };
  }
  if (!isValidFirestoreId(params.targetUid)) {
    return { allowed: false, reason: 'Invalid user ID format.' };
  }
  if (isSuperAdminEmail(params.targetEmail)) {
    return { allowed: false, reason: 'The primary Super Admin privilege cannot be revoked.' };
  }
  return { allowed: true };
}

export function normalizeDelegatedRoleId(raw: unknown): DelegatedAdminRoleId {
  if (
    raw === 'moderator' ||
    raw === 'support' ||
    raw === 'operations' ||
    raw === 'auditor' ||
    raw === 'custom'
  ) {
    return raw;
  }
  return 'custom';
}

export function normalizePermissions(raw: Partial<AdminPermissions> | null | undefined): AdminPermissions {
  if (!raw || typeof raw !== 'object') {
    return { ...EMPTY_ADMIN_PERMISSIONS };
  }
  return {
    viewUsers: raw.viewUsers === true,
    suspendUsers: raw.suspendUsers === true,
    deleteUsers: raw.deleteUsers === true,
    manageSettings: raw.manageSettings === true,
    viewAudit: raw.viewAudit === true,
  };
}

export function hasAnyDelegatedPermission(perms: AdminPermissions): boolean {
  return ALL_ADMIN_PERMISSION_KEYS.some((key) => perms[key] === true);
}

export function hasAdminPermission(
  profile: AdminRoleProfile | null | undefined,
  permission: AdminPermissionKey
): boolean {
  if (!profile || !profile.isAdmin) return false;
  if (profile.isSuperAdmin) return true;
  return profile.permissions[permission] === true;
}

export function canUpdateAdminRole(params: {
  actorUid: string;
  actorEmail?: string | null;
  targetUid: string;
  targetEmail?: string | null;
  permissions: Partial<AdminPermissions>;
}): AdminActionGuardResult {
  if (!isSuperAdminEmail(params.actorEmail)) {
    return { allowed: false, reason: 'Only the primary Super Admin can assign or update roles.' };
  }
  if (!isValidFirestoreId(params.targetUid)) {
    return { allowed: false, reason: 'Invalid user ID format.' };
  }
  if (params.actorUid && params.actorUid === params.targetUid) {
    return { allowed: false, reason: 'You cannot modify your own Super Admin role.' };
  }
  if (isSuperAdminEmail(params.targetEmail)) {
    return { allowed: false, reason: 'The primary Super Admin role is permanently immutable.' };
  }
  const normalized = normalizePermissions(params.permissions);
  if (!hasAnyDelegatedPermission(normalized)) {
    return { allowed: false, reason: 'Enable at least one permission or revoke the role instead.' };
  }
  return { allowed: true };
}

export function formatRoleLabel(role: AdminRoleId | string | null | undefined): string {
  switch (role) {
    case 'super_admin':
      return 'Super Admin';
    case 'moderator':
      return 'Moderator';
    case 'support':
      return 'Support';
    case 'operations':
      return 'Operations';
    case 'auditor':
      return 'Auditor';
    case 'custom':
      return 'Custom';
    default:
      return 'Legacy Role';
  }
}

export function summarizePermissions(perms: AdminPermissions): string {
  const labels = ALL_ADMIN_PERMISSION_KEYS.filter((k) => perms[k]).map(
    (k) => ADMIN_PERMISSION_META[k].label
  );
  return labels.length > 0 ? labels.join(', ') : 'None (restricted)';
}

export function getAuditCategory(action: string): Exclude<AdminAuditCategory, 'all'> {
  if (action === 'ADMIN_GRANTED' || action === 'ADMIN_ROLE_UPDATED' || action === 'ADMIN_REVOKED') {
    return 'roles';
  }
  if (action === 'USER_SUSPENDED' || action === 'USER_RESTORED') {
    return 'moderation';
  }
  if (action === 'USER_DELETED' || action === 'BULK_UNVERIFIED_DELETED') {
    return 'deletions';
  }
  if (action === 'SESSION_REVOKED' || action === 'TOKENS_RESET') {
    return 'sessions';
  }
  return 'settings';
}

export function filterAuditLogs<T extends AdminAuditFilterRow>(
  logs: T[],
  options: {
    searchQuery?: string;
    category?: AdminAuditCategory;
    source?: 'all' | 'server' | 'firestore';
  }
): T[] {
  const q = (options.searchQuery || '').trim().toLowerCase();
  const category = options.category || 'all';
  const source = options.source || 'all';

  return logs.filter((log) => {
    if (source !== 'all' && log.source && log.source !== source) return false;
    if (category !== 'all' && getAuditCategory(log.action) !== category) return false;
    if (!q) return true;
    return (
      log.actorEmail.toLowerCase().includes(q) ||
      log.targetEmail.toLowerCase().includes(q) ||
      log.targetUid.toLowerCase().includes(q) ||
      log.action.toLowerCase().includes(q) ||
      formatAdminActionLabel(log.action).toLowerCase().includes(q) ||
      log.details.toLowerCase().includes(q)
    );
  });
}

export function sanitizeAdminNote(raw: unknown, maxLen = 500): string {
  if (typeof raw !== 'string') return '';
  return raw
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLen);
}

export function sanitizePlatformSettings(
  input: Partial<AdminPlatformSettingsInput>
): AdminPlatformSettingsInput {
  const rawDaily = Number(input.defaultDailyTokens);
  const rawMonthly = Number(input.defaultMonthlyTokens);
  const daily = Number.isFinite(rawDaily)
    ? Math.min(5_000_000, Math.max(100, Math.round(rawDaily)))
    : 25_000;
  const monthlyRaw = Number.isFinite(rawMonthly)
    ? Math.min(50_000_000, Math.max(1_000, Math.round(rawMonthly)))
    : 100_000;
  const monthly = Math.max(monthlyRaw, daily);

  return {
    signupsEnabled: input.signupsEnabled !== false,
    maintenanceMode: input.maintenanceMode === true,
    maintenanceMessage: sanitizeAdminNote(
      input.maintenanceMessage ??
        'NEXUS AI is undergoing brief scheduled maintenance. Some actions may be temporarily paused.',
      300
    ),
    defaultDailyTokens: daily,
    defaultMonthlyTokens: monthly,
  };
}

export function filterAdminUsers(
  users: AdminDirectoryRow[],
  controlsByUid: Record<string, AdminControlRow>,
  adminRoleUids: Set<string>,
  searchQuery: string,
  filter: AdminUserFilter
): AdminDirectoryRow[] {
  const q = searchQuery.trim().toLowerCase();

  return users.filter((u) => {
    const isSuspended = controlsByUid[u.uid]?.suspended === true;
    const isUserAdmin = isSuperAdminEmail(u.email) || adminRoleUids.has(u.uid);

    if (filter === 'verified' && !u.emailVerified) return false;
    if (filter === 'unverified' && u.emailVerified) return false;
    if (filter === 'suspended' && !isSuspended) return false;
    if (filter === 'admins' && !isUserAdmin) return false;

    if (!q) return true;
    return (
      u.displayName.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      u.uid.toLowerCase().includes(q) ||
      u.provider.toLowerCase().includes(q)
    );
  });
}

/**
 * RFC-4180 CSV escaping with spreadsheet formula-injection neutralization.
 * Any value starting with =, +, -, @, tab, or CR is prefixed with a single quote.
 */
export function escapeCsvCell(value: unknown): string {
  const raw = value == null ? '' : String(value);
  const sanitized = raw.replace(/\r?\n/g, ' ');
  const neutralized = /^[=+\-@\t\r]/.test(sanitized) ? `'${sanitized}` : sanitized;
  return `"${neutralized.replace(/"/g, '""')}"`;
}

export function exportUsersToCsv(
  users: AdminDirectoryRow[],
  controlsByUid: Record<string, AdminControlRow>,
  adminRoleUids: Set<string>
): string {
  const headers = [
    'UID',
    'Display Name',
    'Email',
    'Provider',
    'Email Verified',
    'Role',
    'Status',
    'Admin Note',
    'Created At',
    'Last Active',
  ];

  const rows = users.map((u) => {
    const ctrl = controlsByUid[u.uid];
    const role = isSuperAdminEmail(u.email)
      ? 'Super Admin'
      : adminRoleUids.has(u.uid)
      ? 'Admin'
      : 'User';
    const status = ctrl?.suspended ? 'Suspended' : 'Active';
    return [
      escapeCsvCell(u.uid),
      escapeCsvCell(u.displayName),
      escapeCsvCell(u.email),
      escapeCsvCell(u.provider),
      escapeCsvCell(u.emailVerified ? 'Yes' : 'Pending'),
      escapeCsvCell(role),
      escapeCsvCell(status),
      escapeCsvCell(ctrl?.note || ''),
      escapeCsvCell(u.createdAtMs ? new Date(u.createdAtMs).toISOString() : ''),
      escapeCsvCell(u.lastLoginAtMs ? new Date(u.lastLoginAtMs).toISOString() : ''),
    ].join(',');
  });

  return [headers.map(escapeCsvCell).join(','), ...rows].join('\r\n');
}

export function formatAdminActionLabel(action: string): string {
  switch (action) {
    case 'USER_DELETED':
      return 'Deleted Directory Record';
    case 'BULK_UNVERIFIED_DELETED':
      return 'Bulk Deleted Unverified';
    case 'USER_SUSPENDED':
      return 'Suspended Account';
    case 'USER_RESTORED':
      return 'Restored Account';
    case 'SESSION_REVOKED':
      return 'Revoked Active Sessions';
    case 'TOKENS_RESET':
      return 'Reset Token Usage';
    case 'ADMIN_GRANTED':
      return 'Granted Admin Role';
    case 'ADMIN_ROLE_UPDATED':
      return 'Updated Role Permissions';
    case 'ADMIN_REVOKED':
      return 'Revoked Admin Role';
    case 'SETTINGS_UPDATED':
      return 'Updated Platform Settings';
    default:
      return action.replace(/_/g, ' ');
  }
}

export function exportAuditLogsToCsv(logs: AdminAuditFilterRow[]): string {
  const headers = [
    'Timestamp',
    'Source',
    'Action',
    'Action Code',
    'Actor Email',
    'Target',
    'Details',
  ];

  const rows = logs.map((log) =>
    [
      escapeCsvCell(log.createdAtMs ? new Date(log.createdAtMs).toISOString() : ''),
      escapeCsvCell(log.source === 'server' ? 'Server' : 'Firestore'),
      escapeCsvCell(formatAdminActionLabel(log.action)),
      escapeCsvCell(log.action),
      escapeCsvCell(log.actorEmail),
      escapeCsvCell(log.targetEmail || log.targetUid || ''),
      escapeCsvCell(log.details || ''),
    ].join(',')
  );

  return [headers.map(escapeCsvCell).join(','), ...rows].join('\r\n');
}
