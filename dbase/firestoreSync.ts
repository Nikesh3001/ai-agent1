import { User } from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from './firebase';
import {
  AdminActionType,
  AdminControlRow,
  AdminPermissions,
  AdminPlatformSettingsInput,
  AdminRoleProfile,
  DelegatedAdminRoleId,
  EMPTY_ADMIN_PERMISSIONS,
  FULL_ADMIN_PERMISSIONS,
  canDeleteTargetUser,
  canRevokeAdminRole,
  canSuspendTargetUser,
  canUpdateAdminRole,
  formatRoleLabel,
  isSuperAdminEmail,
  isValidEmailAddress,
  isValidFirestoreId,
  normalizeDelegatedRoleId,
  normalizePermissions,
  sanitizeAdminNote,
  sanitizePlatformSettings,
  summarizePermissions,
} from './adminPolicy';
import {
  ChatMessage,
  Conversation,
  FeedbackEntry,
  MemoryCategory,
  MemoryItem,
  ProjectItem,
} from '../frontend/types';

export function sanitizeDocId(raw: string, fallbackPrefix = 'id'): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_\-]/g, '_').slice(0, 128);
  return cleaned || `${fallbackPrefix}-${Date.now()}`;
}

function isVerifiedUser(user: User | null): user is User {
  return Boolean(user && user.uid && user.emailVerified);
}

function toTimestampMs(value: unknown): number {
  if (value && typeof value === 'object' && 'toMillis' in value && typeof (value as { toMillis?: unknown }).toMillis === 'function') {
    return (value as { toMillis: () => number }).toMillis();
  }
  return 0;
}

export async function ensureUserProfile(user: User): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const path = `users/${uid}`;
  const ref = doc(db, 'users', uid);

  const displayName = (
    user.displayName?.trim() ||
    user.email?.split('@')[0]?.trim() ||
    'Nexus User'
  ).slice(0, 120);

  // Check actual JWT claims (not just cached user.emailVerified) and force-refresh once if stale
  let tokenDiagnostics: {
    tokenEmailVerified: boolean | null;
    tokenSubMatches: boolean | null;
    signInProvider: string | null;
  } = {
    tokenEmailVerified: null,
    tokenSubMatches: null,
    signInProvider: null,
  };
  let tokenEmail: string | null = null;

  try {
    let tokenResult = await user.getIdTokenResult();
    if (tokenResult.claims.email_verified !== true || tokenResult.claims.sub !== user.uid) {
      tokenResult = await user.getIdTokenResult(true);
    }
    if (typeof tokenResult.claims.email === 'string' && tokenResult.claims.email.trim()) {
      tokenEmail = tokenResult.claims.email.trim();
    }
    tokenDiagnostics = {
      tokenEmailVerified: tokenResult.claims.email_verified === true,
      tokenSubMatches: tokenResult.claims.sub === user.uid,
      signInProvider: tokenResult.signInProvider ?? null,
    };
    if (!tokenDiagnostics.tokenEmailVerified || !tokenDiagnostics.tokenSubMatches) {
      return;
    }
  } catch {
    return;
  }

  const email = (
    tokenEmail ||
    user.email?.trim().toLowerCase() ||
    'user@example.com'
  ).slice(0, 254);

  let existing;
  try {
    existing = await getDoc(ref);
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path, tokenDiagnostics);
  }

  if (!existing.exists()) {
    try {
      await setDoc(ref, {
        uid,
        displayName,
        email,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, path, tokenDiagnostics);
    }
    return;
  }

  const data = existing.data() || {};
  if (data.displayName === displayName && data.email === email) {
    return;
  }

  try {
    await updateDoc(ref, {
      displayName,
      email,
      updatedAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path, tokenDiagnostics);
  }
}

export const ADMIN_EMAIL = 'nikeshreddy3001@gmail.com';

export type DirectoryProvider = 'google.com' | 'github.com' | 'password' | 'unknown';

export interface UserDirectoryItem {
  uid: string;
  displayName: string;
  email: string;
  provider: DirectoryProvider;
  emailVerified: boolean;
  createdAtMs: number;
  lastLoginAtMs: number;
}

export function isCurrentUserAdmin(user: User | null): boolean {
  if (!user || !user.emailVerified) return false;
  return (user.email?.trim().toLowerCase() || '') === ADMIN_EMAIL;
}

function resolveDirectoryProvider(user: User, tokenSignInProvider?: string | null): DirectoryProvider {
  const raw = tokenSignInProvider || user.providerData?.[0]?.providerId || '';
  if (raw === 'google.com' || raw === 'github.com' || raw === 'password') {
    return raw;
  }
  return 'unknown';
}

const directoryWriteChains = new Map<string, Promise<void>>();
const confirmedDirectoryDocs = new Set<string>();
const confirmedConversationDocs = new Set<string>();
const confirmedMessageDocs = new Set<string>();
const confirmedMemoryDocs = new Set<string>();
const confirmedProjectDocs = new Set<string>();

export function clearFirestoreSyncCaches(): void {
  confirmedDirectoryDocs.clear();
  confirmedConversationDocs.clear();
  confirmedMessageDocs.clear();
  confirmedMemoryDocs.clear();
  confirmedProjectDocs.clear();
}

function getErrorCode(err: unknown): string {
  return err && typeof err === 'object' && 'code' in err
    ? String((err as { code?: unknown }).code || '')
    : '';
}

/**
 * Records safe account metadata (NEVER passwords or secrets) in the
 * write-own, admin-read-only `/user_directory/{uid}` collection.
 */
export async function recordUserDirectoryEntry(user: User): Promise<void> {
  if (!user || !user.uid) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const previous = directoryWriteChains.get(uid) ?? Promise.resolve();
  const next = previous
    .catch(() => undefined)
    .then(() => writeDirectoryEntryInternal(user, uid));
  directoryWriteChains.set(uid, next);
  try {
    await next;
  } finally {
    if (directoryWriteChains.get(uid) === next) {
      directoryWriteChains.delete(uid);
    }
  }
}

async function writeDirectoryEntryInternal(user: User, uid: string): Promise<void> {
  const path = `user_directory/${uid}`;
  const ref = doc(db, 'user_directory', uid);

  let tokenEmail: string | null = null;
  let tokenEmailVerified = user.emailVerified === true;
  let signInProvider: string | null = null;
  const userEmailLower = user.email?.trim().toLowerCase() || '';

  try {
    let tokenResult = await user.getIdTokenResult();
    const claimEmailRaw =
      typeof tokenResult.claims.email === 'string' ? tokenResult.claims.email.trim() : '';
    const claimVerified = tokenResult.claims.email_verified === true;
    // Force-refresh once if email/verification claims lag behind the active User object.
    if (
      claimVerified !== (user.emailVerified === true) ||
      (userEmailLower && claimEmailRaw.toLowerCase() !== userEmailLower)
    ) {
      tokenResult = await user.getIdTokenResult(true);
    }
    if (typeof tokenResult.claims.email === 'string' && tokenResult.claims.email.trim()) {
      // Preserve exact token claim string so firestore.rules equality check never mismatches casing.
      tokenEmail = tokenResult.claims.email.trim();
    }
    tokenEmailVerified = tokenResult.claims.email_verified === true;
    signInProvider = tokenResult.signInProvider ?? null;
  } catch {
    // Fall back to user object properties if token read fails transiently.
  }

  const email = (tokenEmail || userEmailLower || 'unknown@account.local').slice(0, 254);
  const displayName = (
    user.displayName?.trim() ||
    email.split('@')[0]?.trim() ||
    'Nexus User'
  ).slice(0, 120);
  const provider = resolveDirectoryProvider(user, signInProvider);

  const updatePayload = {
    uid,
    displayName,
    email,
    provider,
    emailVerified: tokenEmailVerified,
    lastLoginAt: serverTimestamp(),
  };

  const createPayload = {
    ...updatePayload,
    createdAt: serverTimestamp(),
  };

  const knownExisting = confirmedDirectoryDocs.has(uid);
  const isLikelyNewUser =
    !knownExisting &&
    Boolean(user.metadata?.creationTime) &&
    user.metadata.creationTime === user.metadata.lastSignInTime;

  try {
    if (isLikelyNewUser) {
      await setDoc(ref, createPayload);
    } else {
      await updateDoc(ref, updatePayload);
    }
    confirmedDirectoryDocs.add(uid);
  } catch (err) {
    const code =
      err && typeof err === 'object' && 'code' in err
        ? String((err as { code?: unknown }).code || '')
        : '';
    if (isLikelyNewUser && (code === 'permission-denied' || code === 'already-exists')) {
      // Document may already exist (update-only rule blocks overwriting createdAt).
      try {
        await updateDoc(ref, updatePayload);
        confirmedDirectoryDocs.add(uid);
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.UPDATE, path);
      }
    }
    if (!isLikelyNewUser && (code === 'not-found' || code === 'permission-denied')) {
      try {
        await setDoc(ref, createPayload);
        confirmedDirectoryDocs.add(uid);
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.CREATE, path);
      }
    }
    handleFirestoreError(err, OperationType.WRITE, path);
  }
}

export async function loadAdminUserDirectory(user: User): Promise<UserDirectoryItem[]> {
  if (!user || !user.emailVerified) {
    throw new Error('Verified admin privileges required.');
  }
  const path = 'user_directory';
  try {
    const q = query(collection(db, path), limit(100));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        const providerRaw = String(data.provider || 'unknown');
        const provider: DirectoryProvider =
          providerRaw === 'google.com' ||
          providerRaw === 'github.com' ||
          providerRaw === 'password'
            ? providerRaw
            : 'unknown';
        return {
          uid: String(data.uid || d.id),
          displayName: String(data.displayName || 'Nexus User'),
          email: String(data.email || ''),
          provider,
          emailVerified: data.emailVerified === true,
          createdAtMs: toTimestampMs(data.createdAt),
          lastLoginAtMs: toTimestampMs(data.lastLoginAt),
        };
      })
      .sort((a, b) => b.lastLoginAtMs - a.lastLoginAtMs);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export interface AdminRoleEntry {
  uid: string;
  email: string;
  role: DelegatedAdminRoleId | 'legacy';
  permissions: AdminPermissions;
  isLegacyRole?: boolean;
  grantedBy: string;
  grantedAtMs: number;
  updatedBy: string;
  updatedAtMs: number;
}

export interface AdminAuditLogEntry {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: AdminActionType | string;
  targetUid: string;
  targetEmail: string;
  details: string;
  createdAtMs: number;
}

export interface AdminPlatformSettingsDoc extends AdminPlatformSettingsInput {
  updatedBy: string;
  updatedAtMs: number;
}

export const NON_ADMIN_PROFILE: AdminRoleProfile = {
  isSuperAdmin: false,
  isAdmin: false,
  role: null,
  permissions: { ...EMPTY_ADMIN_PERMISSIONS },
};

export function isSuperAdminUser(user: User | null): boolean {
  if (!user || !user.emailVerified) return false;
  return isSuperAdminEmail(user.email);
}

function parseAdminRoleDoc(id: string, data: Record<string, unknown>): AdminRoleEntry {
  const hasExplicitPerms = Boolean(data.permissions && typeof data.permissions === 'object');
  const role: DelegatedAdminRoleId | 'legacy' = hasExplicitPerms
    ? normalizeDelegatedRoleId(data.role)
    : 'legacy';
  const permissions = hasExplicitPerms
    ? normalizePermissions(data.permissions as Partial<AdminPermissions>)
    : { ...EMPTY_ADMIN_PERMISSIONS };
  const grantedBy = String(data.grantedBy || '');
  const grantedAtMs = toTimestampMs(data.grantedAt);
  return {
    uid: String(data.uid || id),
    email: String(data.email || ''),
    role,
    permissions,
    isLegacyRole: !hasExplicitPerms,
    grantedBy,
    grantedAtMs,
    updatedBy: String(data.updatedBy || grantedBy),
    updatedAtMs: toTimestampMs(data.updatedAt) || grantedAtMs,
  };
}

/**
 * Loads the current verified user's effective admin role and granular permissions.
 * Super Admin always gets full privileges; delegated admins fail closed when suspended
 * or when a legacy role record lacks explicit permission flags.
 */
export async function loadCurrentAdminProfile(user: User | null): Promise<AdminRoleProfile> {
  if (!user || !user.uid || !user.emailVerified) {
    return NON_ADMIN_PROFILE;
  }
  if (isSuperAdminUser(user)) {
    return {
      isSuperAdmin: true,
      isAdmin: true,
      role: 'super_admin',
      permissions: { ...FULL_ADMIN_PERMISSIONS },
    };
  }
  const uid = sanitizeDocId(user.uid, 'user');
  try {
    const [roleSnap, controlSnap] = await Promise.all([
      getDoc(doc(db, 'admin_roles', uid)),
      getDoc(doc(db, 'admin_user_controls', uid)).catch(() => null),
    ]);
    if (!roleSnap.exists()) {
      return NON_ADMIN_PROFILE;
    }
    if (controlSnap?.exists() && controlSnap.data().suspended === true) {
      return NON_ADMIN_PROFILE;
    }
    const parsed = parseAdminRoleDoc(roleSnap.id, roleSnap.data() as Record<string, unknown>);
    return {
      isSuperAdmin: false,
      isAdmin: true,
      role: parsed.role === 'legacy' ? 'custom' : parsed.role,
      permissions: parsed.permissions,
      isLegacyRole: parsed.isLegacyRole,
    };
  } catch {
    return NON_ADMIN_PROFILE;
  }
}

/**
 * Checks if a verified signed-in user has delegated admin privileges in `/admin_roles/{uid}`.
 */
export async function checkDelegatedAdminRole(user: User | null): Promise<boolean> {
  const profile = await loadCurrentAdminProfile(user);
  return profile.isAdmin;
}

async function resolveVerifiedActorEmail(user: User): Promise<string> {
  try {
    const tokenRes = await user.getIdTokenResult();
    if (typeof tokenRes.claims.email === 'string' && tokenRes.claims.email.trim()) {
      return tokenRes.claims.email.trim();
    }
  } catch {
    // Fallback to user object email
  }
  return (user.email?.trim() || '').slice(0, 254);
}

function makeAuditLogId(): string {
  const rand =
    typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID().replace(/-/g, '')
      : `${Math.random().toString(36).slice(2, 12)}${Math.random().toString(36).slice(2, 10)}`;
  return `log_${Date.now()}_${rand}`.slice(0, 128);
}

type AtomicFirestoreAuditAction =
  | 'USER_DELETED'
  | 'USER_SUSPENDED'
  | 'USER_RESTORED'
  | 'ADMIN_GRANTED'
  | 'ADMIN_ROLE_UPDATED'
  | 'ADMIN_REVOKED'
  | 'SETTINGS_UPDATED';

function queueAtomicAuditLog(
  batch: ReturnType<typeof writeBatch>,
  adminUser: User,
  actorEmail: string,
  entry: {
    action: AtomicFirestoreAuditAction;
    targetUid: string;
    targetEmail?: string;
    details: string;
  }
): void {
  const logId = makeAuditLogId();
  batch.set(doc(db, 'admin_audit_logs', logId), {
    actorUid: sanitizeDocId(adminUser.uid, 'admin'),
    actorEmail: actorEmail.slice(0, 254),
    action: entry.action,
    targetUid: String(entry.targetUid || '').slice(0, 128),
    targetEmail: String(entry.targetEmail || '').slice(0, 254),
    details: sanitizeAdminNote(entry.details, 500),
    createdAt: serverTimestamp(),
  });
}

export async function loadAdminUserControls(adminUser: User): Promise<Record<string, AdminControlRow>> {
  if (!adminUser || !adminUser.emailVerified) {
    throw new Error('Verified admin privileges required.');
  }
  const path = 'admin_user_controls';
  try {
    const snap = await getDocs(query(collection(db, path), limit(100)));
    const map: Record<string, AdminControlRow> = {};
    for (const d of snap.docs) {
      const data = d.data();
      const uid = String(data.uid || d.id);
      map[uid] = {
        uid,
        targetEmail: String(data.targetEmail || ''),
        suspended: data.suspended === true,
        note: String(data.note || ''),
        updatedBy: String(data.updatedBy || ''),
        updatedAtMs: toTimestampMs(data.updatedAt),
      };
    }
    return map;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function checkOwnSuspensionStatus(
  user: User | null
): Promise<{ suspended: boolean; note: string }> {
  if (!user || !user.uid || !user.emailVerified || isSuperAdminUser(user)) {
    return { suspended: false, note: '' };
  }
  const uid = sanitizeDocId(user.uid, 'user');
  try {
    const snap = await getDoc(doc(db, 'admin_user_controls', uid));
    if (!snap.exists()) return { suspended: false, note: '' };
    const data = snap.data();
    return {
      suspended: data.suspended === true,
      note: typeof data.note === 'string' ? data.note : '',
    };
  } catch {
    return { suspended: false, note: '' };
  }
}

export async function setAdminUserSuspended(
  adminUser: User,
  target: { uid: string; email: string },
  suspended: boolean,
  note: string
): Promise<AdminControlRow> {
  const guard = canSuspendTargetUser({
    actorUid: adminUser.uid,
    actorEmail: adminUser.email,
    targetUid: target.uid,
    targetEmail: target.email,
  });
  if (suspended && !guard.allowed) {
    throw new Error(guard.reason || 'Action not allowed.');
  }
  if (!isValidFirestoreId(target.uid)) {
    throw new Error('Invalid user ID.');
  }

  const path = `admin_user_controls/${target.uid}`;
  const actorEmail = await resolveVerifiedActorEmail(adminUser);
  const safeNote = sanitizeAdminNote(note, 500);
  const safeTargetEmail = (target.email || '').trim().slice(0, 254);

  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'admin_user_controls', target.uid), {
      uid: target.uid,
      targetEmail: safeTargetEmail,
      suspended: suspended === true,
      note: safeNote,
      updatedBy: actorEmail.slice(0, 254),
      updatedAt: serverTimestamp(),
    });
    queueAtomicAuditLog(batch, adminUser, actorEmail, {
      action: suspended ? 'USER_SUSPENDED' : 'USER_RESTORED',
      targetUid: target.uid,
      targetEmail: safeTargetEmail,
      details: safeNote || (suspended ? 'Account suspended by admin' : 'Account restored by admin'),
    });
    await batch.commit();
    return {
      uid: target.uid,
      targetEmail: safeTargetEmail,
      suspended: suspended === true,
      note: safeNote,
      updatedBy: actorEmail,
      updatedAtMs: Date.now(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteAdminUserDirectoryEntry(
  adminUser: User,
  target: { uid: string; email: string },
  detailsOverride?: string
): Promise<void> {
  const guard = canDeleteTargetUser({
    actorUid: adminUser.uid,
    actorEmail: adminUser.email,
    targetUid: target.uid,
    targetEmail: target.email,
  });
  if (!guard.allowed) {
    throw new Error(guard.reason || 'Cannot delete this account record.');
  }

  const path = `user_directory/${target.uid}`;
  const actorEmail = await resolveVerifiedActorEmail(adminUser);
  if (!actorEmail) {
    throw new Error('Verified admin email claim is required.');
  }
  try {
    const batch = writeBatch(db);
    batch.delete(doc(db, 'user_directory', target.uid));
    queueAtomicAuditLog(batch, adminUser, actorEmail, {
      action: 'USER_DELETED',
      targetUid: target.uid,
      targetEmail: target.email,
      details: detailsOverride || 'Removed directory and control record from Firestore.',
    });
    await batch.commit();
    // Best-effort cleanup of optional control record outside the batch so missing docs never abort deletion
    await deleteDoc(doc(db, 'admin_user_controls', target.uid)).catch(() => undefined);
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadAdminPlatformSettings(): Promise<AdminPlatformSettingsDoc> {
  const defaults: AdminPlatformSettingsDoc = {
    signupsEnabled: true,
    maintenanceMode: false,
    maintenanceMessage:
      'NEXUS AI is undergoing brief scheduled maintenance. Some actions may be temporarily paused.',
    defaultDailyTokens: 25_000,
    defaultMonthlyTokens: 100_000,
    updatedBy: '',
    updatedAtMs: 0,
  };
  try {
    const snap = await getDoc(doc(db, 'admin_settings', 'platform'));
    if (!snap.exists()) return defaults;
    const data = snap.data();
    const cleaned = sanitizePlatformSettings({
      signupsEnabled: data.signupsEnabled !== false,
      maintenanceMode: data.maintenanceMode === true,
      maintenanceMessage:
        typeof data.maintenanceMessage === 'string'
          ? data.maintenanceMessage
          : defaults.maintenanceMessage,
      defaultDailyTokens: Number(data.defaultDailyTokens ?? defaults.defaultDailyTokens),
      defaultMonthlyTokens: Number(data.defaultMonthlyTokens ?? defaults.defaultMonthlyTokens),
    });
    return {
      ...cleaned,
      updatedBy: typeof data.updatedBy === 'string' ? data.updatedBy : '',
      updatedAtMs: toTimestampMs(data.updatedAt),
    };
  } catch {
    return defaults;
  }
}

export async function saveAdminPlatformSettings(
  adminUser: User,
  input: AdminPlatformSettingsInput
): Promise<AdminPlatformSettingsDoc> {
  const path = 'admin_settings/platform';
  const cleaned = sanitizePlatformSettings(input);
  const actorEmail = await resolveVerifiedActorEmail(adminUser);
  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'admin_settings', 'platform'), {
      ...cleaned,
      updatedBy: actorEmail.slice(0, 254),
      updatedAt: serverTimestamp(),
    });
    queueAtomicAuditLog(batch, adminUser, actorEmail, {
      action: 'SETTINGS_UPDATED',
      targetUid: 'platform',
      targetEmail: '',
      details: `signups=${cleaned.signupsEnabled}, maintenance=${cleaned.maintenanceMode}, dailyRef=${cleaned.defaultDailyTokens}, monthlyRef=${cleaned.defaultMonthlyTokens}`,
    });
    await batch.commit();
    return {
      ...cleaned,
      updatedBy: actorEmail,
      updatedAtMs: Date.now(),
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function loadAdminRoles(adminUser: User): Promise<AdminRoleEntry[]> {
  if (!adminUser || !adminUser.emailVerified) {
    throw new Error('Verified admin privileges required.');
  }
  const path = 'admin_roles';
  try {
    const snap = await getDocs(query(collection(db, path), limit(50)));
    return snap.docs
      .map((d) => parseAdminRoleDoc(d.id, d.data() as Record<string, unknown>))
      .sort((a, b) => b.updatedAtMs - a.updatedAtMs);
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function grantAdminRole(
  superAdminUser: User,
  targetUidRaw: string,
  targetEmailRaw: string,
  roleRaw: DelegatedAdminRoleId,
  permissionsRaw: Partial<AdminPermissions>
): Promise<AdminRoleEntry> {
  if (!isSuperAdminUser(superAdminUser)) {
    throw new Error('Only the primary Super Admin can grant admin privileges.');
  }
  const targetUid = targetUidRaw.trim();
  const targetEmail = targetEmailRaw.trim().toLowerCase();
  const role = normalizeDelegatedRoleId(roleRaw);
  const permissions = normalizePermissions(permissionsRaw);

  if (!isValidFirestoreId(targetUid)) {
    throw new Error('Target UID must contain only letters, numbers, underscores, or hyphens.');
  }
  if (!isValidEmailAddress(targetEmail)) {
    throw new Error('Please enter a valid email address.');
  }
  if (targetUid === superAdminUser.uid || isSuperAdminEmail(targetEmail)) {
    throw new Error('The primary Super Admin already holds full privileges.');
  }
  const guard = canUpdateAdminRole({
    actorUid: superAdminUser.uid,
    actorEmail: superAdminUser.email,
    targetUid,
    targetEmail,
    permissions,
  });
  if (!guard.allowed) {
    throw new Error(guard.reason || 'Select at least one permission to grant.');
  }

  const path = `admin_roles/${targetUid}`;
  const actorEmail = await resolveVerifiedActorEmail(superAdminUser);
  const nowMs = Date.now();
  try {
    const batch = writeBatch(db);
    batch.set(doc(db, 'admin_roles', targetUid), {
      uid: targetUid,
      email: targetEmail.slice(0, 254),
      role,
      permissions,
      grantedBy: actorEmail.slice(0, 254),
      grantedAt: serverTimestamp(),
      updatedBy: actorEmail.slice(0, 254),
      updatedAt: serverTimestamp(),
    });
    queueAtomicAuditLog(batch, superAdminUser, actorEmail, {
      action: 'ADMIN_GRANTED',
      targetUid,
      targetEmail,
      details: `Role=${formatRoleLabel(role)}; permissions=[${summarizePermissions(permissions)}]`,
    });
    await batch.commit();
    return {
      uid: targetUid,
      email: targetEmail,
      role,
      permissions,
      isLegacyRole: false,
      grantedBy: actorEmail,
      grantedAtMs: nowMs,
      updatedBy: actorEmail,
      updatedAtMs: nowMs,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function updateAdminRolePermissions(
  superAdminUser: User,
  existingRole: AdminRoleEntry,
  nextRoleRaw: DelegatedAdminRoleId,
  nextPermissionsRaw: Partial<AdminPermissions>
): Promise<AdminRoleEntry> {
  const nextRole = normalizeDelegatedRoleId(nextRoleRaw);
  const nextPermissions = normalizePermissions(nextPermissionsRaw);
  const guard = canUpdateAdminRole({
    actorUid: superAdminUser.uid,
    actorEmail: superAdminUser.email,
    targetUid: existingRole.uid,
    targetEmail: existingRole.email,
    permissions: nextPermissions,
  });
  if (!guard.allowed) {
    throw new Error(guard.reason || 'Unable to update admin role permissions.');
  }

  const path = `admin_roles/${existingRole.uid}`;
  const actorEmail = await resolveVerifiedActorEmail(superAdminUser);
  const nowMs = Date.now();
  try {
    const batch = writeBatch(db);
    batch.update(doc(db, 'admin_roles', existingRole.uid), {
      role: nextRole,
      permissions: nextPermissions,
      updatedBy: actorEmail.slice(0, 254),
      updatedAt: serverTimestamp(),
    });
    queueAtomicAuditLog(batch, superAdminUser, actorEmail, {
      action: 'ADMIN_ROLE_UPDATED',
      targetUid: existingRole.uid,
      targetEmail: existingRole.email,
      details: `Role=${formatRoleLabel(nextRole)}; permissions=[${summarizePermissions(nextPermissions)}]`,
    });
    await batch.commit();
    return {
      ...existingRole,
      role: nextRole,
      permissions: nextPermissions,
      isLegacyRole: false,
      updatedBy: actorEmail,
      updatedAtMs: nowMs,
    };
  } catch (error) {
    handleFirestoreError(error, OperationType.UPDATE, path);
  }
}

export async function revokeAdminRole(
  superAdminUser: User,
  targetUid: string,
  targetEmail: string
): Promise<void> {
  const guard = canRevokeAdminRole({
    actorEmail: superAdminUser.email,
    targetUid,
    targetEmail,
  });
  if (!guard.allowed) {
    throw new Error(guard.reason || 'Unable to revoke admin role.');
  }
  const path = `admin_roles/${targetUid}`;
  const actorEmail = await resolveVerifiedActorEmail(superAdminUser);
  if (!actorEmail) {
    throw new Error('Verified Super Admin email claim is required.');
  }
  try {
    const batch = writeBatch(db);
    batch.delete(doc(db, 'admin_roles', targetUid));
    queueAtomicAuditLog(batch, superAdminUser, actorEmail, {
      action: 'ADMIN_REVOKED',
      targetUid,
      targetEmail,
      details: 'Revoked delegated Admin Console privileges.',
    });
    await batch.commit();
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadAdminAuditLogs(adminUser: User): Promise<AdminAuditLogEntry[]> {
  if (!adminUser || !adminUser.emailVerified) {
    throw new Error('Verified admin privileges required.');
  }
  const path = 'admin_audit_logs';
  try {
    const snap = await getDocs(
      query(collection(db, path), orderBy('createdAt', 'desc'), limit(50))
    );
    return snap.docs.map((d) => {
      const data = d.data();
      return {
        id: d.id,
        actorUid: String(data.actorUid || ''),
        actorEmail: String(data.actorEmail || ''),
        action: String(data.action || ''),
        targetUid: String(data.targetUid || ''),
        targetEmail: String(data.targetEmail || ''),
        details: String(data.details || ''),
        createdAtMs: toTimestampMs(data.createdAt),
      };
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function loadCloudMemories(user: User): Promise<MemoryItem[]> {
  if (!isVerifiedUser(user)) return [];
  const uid = sanitizeDocId(user.uid, 'user');
  const path = `users/${uid}/memories`;

  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        confirmedMemoryDocs.add(`${uid}/${d.id}`);
        return { data: d.data(), id: d.id, ts: toTimestampMs(d.data().updatedAt) };
      })
      .sort((a, b) => b.ts - a.ts)
      .map(({ data, id }) => ({
        id,
        category: (data.category as MemoryCategory) || 'saved_facts',
        title: String(data.title || 'Untitled'),
        content: String(data.content || ''),
        priority: typeof data.priority === 'number' ? data.priority : 3,
        embedding: Array.isArray(data.embedding) ? data.embedding : undefined,
        updatedAt: 'Synced',
      }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function upsertCloudMemory(user: User, memory: MemoryItem): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const memId = sanitizeDocId(memory.id, 'mem');
  const cacheKey = `${uid}/${memId}`;
  const path = `users/${uid}/memories/${memId}`;
  const ref = doc(db, 'users', uid, 'memories', memId);

  const safeTitle = memory.title.trim().slice(0, 160) || 'Memory';
  const safeContent = memory.content.trim().slice(0, 4000) || 'Empty';
  const safePriority = Math.min(5, Math.max(1, Math.round(memory.priority ?? 3)));
  const safeEmbedding = Array.isArray(memory.embedding)
    ? memory.embedding.filter((n) => typeof n === 'number' && Number.isFinite(n)).slice(0, 3072)
    : undefined;

  const updateData = {
    category: memory.category,
    title: safeTitle,
    content: safeContent,
    priority: safePriority,
    ...(safeEmbedding ? { embedding: safeEmbedding } : {}),
    updatedAt: serverTimestamp(),
  };

  try {
    if (confirmedMemoryDocs.has(cacheKey)) {
      await updateDoc(ref, updateData);
    } else {
      await setDoc(ref, {
        ownerId: uid,
        ...updateData,
        createdAt: serverTimestamp(),
      });
      confirmedMemoryDocs.add(cacheKey);
    }
  } catch (error) {
    const code = getErrorCode(error);
    if (confirmedMemoryDocs.has(cacheKey) && code === 'not-found') {
      try {
        await setDoc(ref, { ownerId: uid, ...updateData, createdAt: serverTimestamp() });
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.CREATE, path);
      }
    }
    if (!confirmedMemoryDocs.has(cacheKey) && (code === 'permission-denied' || code === 'already-exists')) {
      try {
        await updateDoc(ref, updateData);
        confirmedMemoryDocs.add(cacheKey);
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.UPDATE, path);
      }
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteCloudMemory(user: User, memoryId: string): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const memId = sanitizeDocId(memoryId, 'mem');
  const path = `users/${uid}/memories/${memId}`;

  try {
    await deleteDoc(doc(db, 'users', uid, 'memories', memId));
    confirmedMemoryDocs.delete(`${uid}/${memId}`);
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadCloudConversations(user: User): Promise<Conversation[]> {
  if (!isVerifiedUser(user)) return [];
  const uid = sanitizeDocId(user.uid, 'user');
  const convPath = `users/${uid}/conversations`;

  try {
    const q = query(collection(db, convPath), where('ownerId', '==', uid), limit(25));
    const snap = await getDocs(q);
    const orderedDocs = [...snap.docs].sort(
      (a, b) => toTimestampMs(b.data().updatedAt) - toTimestampMs(a.data().updatedAt)
    );
    const results = await Promise.all(
      orderedDocs.map(async (d): Promise<Conversation> => {
        const data = d.data();
        confirmedConversationDocs.add(`${uid}/${d.id}`);
        const msgPath = `users/${uid}/conversations/${d.id}/messages`;
        const msgSnap = await getDocs(
          query(collection(db, msgPath), where('ownerId', '==', uid), limit(50))
        );
        const orderedMsgs = [...msgSnap.docs].sort(
          (a, b) => toTimestampMs(a.data().createdAt) - toTimestampMs(b.data().createdAt)
        );
        const messages: ChatMessage[] = orderedMsgs.map((md) => {
          confirmedMessageDocs.add(`${uid}/${d.id}/${md.id}`);
          const m = md.data();
          return {
            id: md.id,
            role: m.role === 'user' ? 'user' : 'assistant',
            content: String(m.content || ''),
            timestamp: String(m.timestampLabel || 'Synced'),
            modelLabel: typeof m.modelLabel === 'string' ? m.modelLabel : undefined,
            toolUsed: typeof m.toolUsed === 'string' ? (m.toolUsed as any) : null,
            feedback: m.feedback === 'up' || m.feedback === 'down' ? m.feedback : null,
          };
        });

        return {
          id: d.id,
          title: String(data.title || 'Untitled Chat'),
          pinned: Boolean(data.pinned),
          projectId: typeof data.projectId === 'string' ? data.projectId : null,
          updatedAt: toTimestampMs(data.updatedAt) || Date.now(),
          messages,
        };
      })
    );

    return results;
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, convPath);
  }
}

export async function upsertCloudConversation(
  user: User,
  conversation: Conversation
): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const convId = sanitizeDocId(conversation.id, 'conv');
  const cacheKey = `${uid}/${convId}`;
  const path = `users/${uid}/conversations/${convId}`;
  const ref = doc(db, 'users', uid, 'conversations', convId);

  const safeTitle = conversation.title.trim().slice(0, 200) || 'Untitled Chat';
  const safeProjectId = conversation.projectId
    ? sanitizeDocId(conversation.projectId, 'proj')
    : null;

  const updateData = {
    title: safeTitle,
    pinned: Boolean(conversation.pinned),
    projectId: safeProjectId,
    updatedAt: serverTimestamp(),
  };

  try {
    if (confirmedConversationDocs.has(cacheKey)) {
      await updateDoc(ref, updateData);
    } else {
      await setDoc(ref, {
        ownerId: uid,
        ...updateData,
        createdAt: serverTimestamp(),
      });
      confirmedConversationDocs.add(cacheKey);
    }
  } catch (error) {
    const code = getErrorCode(error);
    if (confirmedConversationDocs.has(cacheKey) && code === 'not-found') {
      try {
        await setDoc(ref, { ownerId: uid, ...updateData, createdAt: serverTimestamp() });
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.CREATE, path);
      }
    }
    if (!confirmedConversationDocs.has(cacheKey) && (code === 'permission-denied' || code === 'already-exists')) {
      try {
        await updateDoc(ref, updateData);
        confirmedConversationDocs.add(cacheKey);
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.UPDATE, path);
      }
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function upsertCloudMessage(
  user: User,
  conversation: Conversation,
  message: ChatMessage
): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const convId = sanitizeDocId(conversation.id, 'conv');
  const msgId = sanitizeDocId(message.id, 'msg');
  const convCacheKey = `${uid}/${convId}`;
  const msgCacheKey = `${uid}/${convId}/${msgId}`;

  // Ensure parent conversation document exists before writing child message (skip redundant write when already confirmed)
  if (!confirmedConversationDocs.has(convCacheKey)) {
    await upsertCloudConversation(user, conversation);
  } else {
    void upsertCloudConversation(user, conversation);
  }

  const path = `users/${uid}/conversations/${convId}/messages/${msgId}`;
  const ref = doc(db, 'users', uid, 'conversations', convId, 'messages', msgId);
  const safeContent = message.content.trim().slice(0, 40000) || '...';

  const updateData = {
    content: safeContent,
    feedback: message.feedback ?? null,
  };

  try {
    if (confirmedMessageDocs.has(msgCacheKey)) {
      await updateDoc(ref, updateData);
    } else {
      await setDoc(ref, {
        ownerId: uid,
        role: message.role,
        content: safeContent,
        timestampLabel: (message.timestamp || '').slice(0, 40),
        ...(message.modelLabel ? { modelLabel: message.modelLabel.slice(0, 80) } : {}),
        toolUsed: message.toolUsed ? message.toolUsed.slice(0, 80) : null,
        feedback: message.feedback ?? null,
        createdAt: serverTimestamp(),
      });
      confirmedMessageDocs.add(msgCacheKey);
    }
  } catch (error) {
    const code = getErrorCode(error);
    if (confirmedMessageDocs.has(msgCacheKey) && code === 'not-found') {
      try {
        await setDoc(ref, {
          ownerId: uid,
          role: message.role,
          content: safeContent,
          timestampLabel: (message.timestamp || '').slice(0, 40),
          ...(message.modelLabel ? { modelLabel: message.modelLabel.slice(0, 80) } : {}),
          toolUsed: message.toolUsed ? message.toolUsed.slice(0, 80) : null,
          feedback: message.feedback ?? null,
          createdAt: serverTimestamp(),
        });
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.CREATE, path);
      }
    }
    if (!confirmedMessageDocs.has(msgCacheKey) && (code === 'permission-denied' || code === 'already-exists')) {
      try {
        await updateDoc(ref, updateData);
        confirmedMessageDocs.add(msgCacheKey);
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.UPDATE, path);
      }
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteCloudConversation(user: User, conversationId: string): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const convId = sanitizeDocId(conversationId, 'conv');
  const path = `users/${uid}/conversations/${convId}`;
  const msgPath = `${path}/messages`;

  try {
    // Cascade-delete child message documents so no orphaned records remain
    const msgSnap = await getDocs(query(collection(db, msgPath), where('ownerId', '==', uid), limit(200)));
    if (!msgSnap.empty) {
      await Promise.all(
        msgSnap.docs.map((md) => {
          confirmedMessageDocs.delete(`${uid}/${convId}/${md.id}`);
          return deleteDoc(doc(db, 'users', uid, 'conversations', convId, 'messages', md.id));
        })
      );
    }
    await deleteDoc(doc(db, 'users', uid, 'conversations', convId));
    confirmedConversationDocs.delete(`${uid}/${convId}`);
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function loadCloudProjects(user: User): Promise<ProjectItem[]> {
  if (!isVerifiedUser(user)) return [];
  const uid = sanitizeDocId(user.uid, 'user');
  const path = `users/${uid}/projects`;

  try {
    const snap = await getDocs(query(collection(db, path), where('ownerId', '==', uid), limit(50)));
    return snap.docs
      .map((d) => {
        confirmedProjectDocs.add(`${uid}/${d.id}`);
        return { data: d.data(), id: d.id, ts: toTimestampMs(d.data().updatedAt) };
      })
      .sort((a, b) => b.ts - a.ts)
      .map(({ data, id, ts }) => ({
        id,
        name: String(data.name || 'Project'),
        description: String(data.description || ''),
        systemPrompt: String(data.systemPrompt || ''),
        createdAt: ts || Date.now(),
      }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}

export async function upsertCloudProject(user: User, project: ProjectItem): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const projId = sanitizeDocId(project.id, 'proj');
  const cacheKey = `${uid}/${projId}`;
  const path = `users/${uid}/projects/${projId}`;
  const ref = doc(db, 'users', uid, 'projects', projId);

  const updateData = {
    name: project.name.trim().slice(0, 160) || 'Project',
    description: project.description.trim().slice(0, 500),
    systemPrompt: project.systemPrompt.trim().slice(0, 4000),
    updatedAt: serverTimestamp(),
  };

  try {
    if (confirmedProjectDocs.has(cacheKey)) {
      await updateDoc(ref, updateData);
    } else {
      await setDoc(ref, {
        ownerId: uid,
        ...updateData,
        createdAt: serverTimestamp(),
      });
      confirmedProjectDocs.add(cacheKey);
    }
  } catch (error) {
    const code = getErrorCode(error);
    if (confirmedProjectDocs.has(cacheKey) && code === 'not-found') {
      try {
        await setDoc(ref, { ownerId: uid, ...updateData, createdAt: serverTimestamp() });
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.CREATE, path);
      }
    }
    if (!confirmedProjectDocs.has(cacheKey) && (code === 'permission-denied' || code === 'already-exists')) {
      try {
        await updateDoc(ref, updateData);
        confirmedProjectDocs.add(cacheKey);
        return;
      } catch (retryErr) {
        handleFirestoreError(retryErr, OperationType.UPDATE, path);
      }
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function deleteCloudProject(user: User, projectId: string): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const projId = sanitizeDocId(projectId, 'proj');
  const path = `users/${uid}/projects/${projId}`;

  try {
    await deleteDoc(doc(db, 'users', uid, 'projects', projId));
    confirmedProjectDocs.delete(`${uid}/${projId}`);
  } catch (error) {
    handleFirestoreError(error, OperationType.DELETE, path);
  }
}

export async function saveCloudFeedback(user: User, entry: FeedbackEntry): Promise<void> {
  if (!isVerifiedUser(user)) return;
  const uid = sanitizeDocId(user.uid, 'user');
  const fbId = sanitizeDocId(entry.id, 'fb');
  const path = `users/${uid}/feedback/${fbId}`;
  const ref = doc(db, 'users', uid, 'feedback', fbId);

  try {
    await setDoc(ref, {
      ownerId: uid,
      conversationId: sanitizeDocId(entry.conversationId, 'conv'),
      messageId: sanitizeDocId(entry.messageId, 'msg'),
      rating: entry.rating,
      ...(entry.note ? { note: entry.note.trim().slice(0, 1000) } : {}),
      ...(entry.modelLabel ? { modelLabel: entry.modelLabel.slice(0, 80) } : {}),
      createdAt: serverTimestamp(),
    });
  } catch (error) {
    handleFirestoreError(error, OperationType.CREATE, path);
  }
}

export async function loadCloudFeedback(user: User): Promise<FeedbackEntry[]> {
  if (!isVerifiedUser(user)) return [];
  const uid = sanitizeDocId(user.uid, 'user');
  const path = `users/${uid}/feedback`;

  try {
    const snap = await getDocs(query(collection(db, path), where('ownerId', '==', uid), limit(25)));
    return snap.docs
      .map((d) => ({ data: d.data(), id: d.id, ts: toTimestampMs(d.data().createdAt) }))
      .sort((a, b) => b.ts - a.ts)
      .map(({ data, id }) => ({
        id,
        conversationId: String(data.conversationId || ''),
        messageId: String(data.messageId || ''),
        rating: (data.rating === 'down' ? 'down' : 'up') as FeedbackEntry['rating'],
        note: typeof data.note === 'string' ? data.note : undefined,
        modelLabel: typeof data.modelLabel === 'string' ? data.modelLabel : undefined,
        createdAt: 'Synced',
      }));
  } catch (error) {
    handleFirestoreError(error, OperationType.LIST, path);
  }
}
