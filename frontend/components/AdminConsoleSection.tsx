import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { User } from 'firebase/auth';
import {
  ADMIN_PERMISSION_META,
  ADMIN_ROLE_PRESETS,
  ALL_ADMIN_PERMISSION_KEYS,
  AdminAuditCategory,
  AdminControlRow,
  AdminPermissions,
  AdminRoleProfile,
  AdminUserFilter,
  DelegatedAdminRoleId,
  EMPTY_ADMIN_PERMISSIONS,
  FULL_ADMIN_PERMISSIONS,
  SUPER_ADMIN_EMAIL,
  canDeleteTargetUser,
  canRevokeAdminRole,
  canSuspendTargetUser,
  canUpdateAdminRole,
  exportAuditLogsToCsv,
  exportUsersToCsv,
  filterAdminUsers,
  filterAuditLogs,
  formatAdminActionLabel,
  formatRoleLabel,
  getAuditCategory,
  hasAdminPermission,
  hasAnyDelegatedPermission,
  isSuperAdminEmail,
  sanitizeAdminNote,
  summarizePermissions,
} from '../../dbase/adminPolicy';
import {
  AdminAuditLogEntry,
  AdminPlatformSettingsDoc,
  AdminRoleEntry,
  UserDirectoryItem,
  deleteAdminUserDirectoryEntry,
  grantAdminRole,
  isSuperAdminUser,
  loadAdminAuditLogs,
  loadAdminPlatformSettings,
  loadAdminRoles,
  loadAdminUserControls,
  loadAdminUserDirectory,
  revokeAdminRole,
  saveAdminPlatformSettings,
  setAdminUserSuspended,
  updateAdminRolePermissions,
  writeAdminAuditLog,
} from '../../dbase/firestoreSync';

type AdminSubTab = 'users' | 'privileges' | 'operations' | 'audit';

interface ServerAdminStatus {
  ok: boolean;
  uptimeSec: number;
  authPolicy: string;
  providers: {
    geminiConfigured: boolean;
    nvidiaConfigured: boolean;
    ttsAvailable: boolean;
    ttsCooldownRemainingMs: number;
  };
  tokens: {
    trackedAccounts: number;
    activeReservations: number;
    totalDailyTokensUsed: number;
    totalMonthlyTokensUsed: number;
    totalAllTimeTokens: number;
    config: {
      dailyLimit: number;
      monthlyAllowance: number;
      warningThresholdPct: number;
    };
  };
  securityControls?: {
    suspendedCount: number;
    revokedUserCount: number;
    auditLogCount: number;
    signupsEnabled: boolean;
    maintenanceMode: boolean;
  };
  securityPipeline: string;
}

interface CombinedAuditLogEntry extends AdminAuditLogEntry {
  source: 'server' | 'firestore';
}

interface AdminConsoleSectionProps {
  firebaseUser: User | null;
  adminProfile?: AdminRoleProfile;
  getAuthHeaders?: () => Promise<Record<string, string>>;
  onPlatformSettingsChanged?: (next: AdminPlatformSettingsDoc) => void;
  onRefreshOwnTokenUsage?: () => void;
}

function formatDuration(totalSec: number): string {
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = Math.floor(totalSec % 60);
  if (hrs > 0) return `${hrs}h ${mins}m`;
  if (mins > 0) return `${mins}m ${secs}s`;
  return `${secs}s`;
}

function providerLabel(provider: UserDirectoryItem['provider']): string {
  if (provider === 'google.com') return 'Google';
  if (provider === 'github.com') return 'GitHub';
  if (provider === 'password') return 'Email / Password';
  return 'Unknown';
}

function matchesPreset(perms: AdminPermissions, presetId: DelegatedAdminRoleId): boolean {
  const preset = ADMIN_ROLE_PRESETS[presetId].permissions;
  return ALL_ADMIN_PERMISSION_KEYS.every((k) => perms[k] === preset[k]);
}

function detectRoleFromPermissions(perms: AdminPermissions): DelegatedAdminRoleId {
  const candidates: DelegatedAdminRoleId[] = ['moderator', 'support', 'operations', 'auditor'];
  for (const id of candidates) {
    if (matchesPreset(perms, id)) return id;
  }
  return 'custom';
}

export const AdminConsoleSection: React.FC<AdminConsoleSectionProps> = ({
  firebaseUser,
  adminProfile,
  getAuthHeaders,
  onPlatformSettingsChanged,
  onRefreshOwnTokenUsage,
}) => {
  const [subTab, setSubTab] = useState<AdminSubTab>('users');
  const [loading, setLoading] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const [users, setUsers] = useState<UserDirectoryItem[]>([]);
  const [controlsByUid, setControlsByUid] = useState<Record<string, AdminControlRow>>({});
  const [roles, setRoles] = useState<AdminRoleEntry[]>([]);
  const [auditLogs, setAuditLogs] = useState<CombinedAuditLogEntry[]>([]);

  const [searchQuery, setSearchQuery] = useState('');
  const [userFilter, setUserFilter] = useState<AdminUserFilter>('all');
  const [confirmDeleteUid, setConfirmDeleteUid] = useState<string | null>(null);
  const [confirmBulkUnverified, setConfirmBulkUnverified] = useState(false);
  const [editingControlUid, setEditingControlUid] = useState<string | null>(null);
  const [controlNoteDraft, setControlNoteDraft] = useState('');

  // Privileges form
  const [newAdminUid, setNewAdminUid] = useState('');
  const [newAdminEmail, setNewAdminEmail] = useState('');
  const [newAdminRole, setNewAdminRole] = useState<DelegatedAdminRoleId>('moderator');
  const [newAdminPerms, setNewAdminPerms] = useState<AdminPermissions>({
    ...ADMIN_ROLE_PRESETS.moderator.permissions,
  });
  const [editingRoleUid, setEditingRoleUid] = useState<string | null>(null);
  const [editingRoleId, setEditingRoleId] = useState<DelegatedAdminRoleId>('moderator');
  const [editingRolePerms, setEditingRolePerms] = useState<AdminPermissions>({
    ...EMPTY_ADMIN_PERMISSIONS,
  });
  const [confirmRevokeUid, setConfirmRevokeUid] = useState<string | null>(null);

  // Audit filters
  const [auditSearch, setAuditSearch] = useState('');
  const [auditCategory, setAuditCategory] = useState<AdminAuditCategory>('all');
  const [auditSource, setAuditSource] = useState<'all' | 'server' | 'firestore'>('all');

  // Operations & platform settings
  const [serverStatus, setServerStatus] = useState<ServerAdminStatus | null>(null);
  const [serverStatusError, setServerStatusError] = useState<string | null>(null);
  const [serverStatusLoading, setServerStatusLoading] = useState(false);
  const [platformDraft, setPlatformDraft] = useState<AdminPlatformSettingsDoc>({
    signupsEnabled: true,
    maintenanceMode: false,
    maintenanceMessage:
      'NEXUS AI is undergoing brief scheduled maintenance. Some actions may be temporarily paused.',
    defaultDailyTokens: 25_000,
    defaultMonthlyTokens: 100_000,
    updatedBy: '',
    updatedAtMs: 0,
  });
  const [savingSettings, setSavingSettings] = useState(false);

  const isSuperAdmin = isSuperAdminUser(firebaseUser);
  const actorUid = firebaseUser?.uid || '';
  const actorEmail = firebaseUser?.email || '';

  const effectiveProfile: AdminRoleProfile = useMemo(() => {
    if (isSuperAdmin) {
      return {
        isSuperAdmin: true,
        isAdmin: true,
        role: 'super_admin',
        permissions: { ...FULL_ADMIN_PERMISSIONS },
      };
    }
    return (
      adminProfile || {
        isSuperAdmin: false,
        isAdmin: false,
        role: null,
        permissions: { ...EMPTY_ADMIN_PERMISSIONS },
      }
    );
  }, [isSuperAdmin, adminProfile]);

  const canViewUsers = hasAdminPermission(effectiveProfile, 'viewUsers');
  const canSuspendUsers = hasAdminPermission(effectiveProfile, 'suspendUsers');
  const canDeleteUsers = hasAdminPermission(effectiveProfile, 'deleteUsers');
  const canManageSettings = hasAdminPermission(effectiveProfile, 'manageSettings');
  const canViewAudit = hasAdminPermission(effectiveProfile, 'viewAudit');

  const visibleTabs = useMemo(() => {
    const tabs: Array<{ id: AdminSubTab; label: string; icon: string }> = [];
    if (canViewUsers) tabs.push({ id: 'users', label: 'Users', icon: 'group' });
    tabs.push({ id: 'privileges', label: 'Privileges', icon: 'shield_person' });
    if (canManageSettings || isSuperAdmin) {
      tabs.push({ id: 'operations', label: 'Operations & System', icon: 'tune' });
    }
    if (canViewAudit) tabs.push({ id: 'audit', label: 'Audit Log', icon: 'history' });
    return tabs;
  }, [canViewUsers, canManageSettings, canViewAudit, isSuperAdmin]);

  useEffect(() => {
    if (!visibleTabs.some((t) => t.id === subTab)) {
      setSubTab(visibleTabs[0]?.id || 'privileges');
    }
  }, [visibleTabs, subTab]);

  const adminRoleUids = useMemo(() => new Set(roles.map((r) => r.uid)), [roles]);
  const rolesByUid = useMemo(() => {
    const map: Record<string, AdminRoleEntry> = {};
    for (const r of roles) map[r.uid] = r;
    return map;
  }, [roles]);

  const showNotice = useCallback((msg: string) => {
    setErrorMsg(null);
    setNoticeMsg(msg);
  }, []);

  const showError = useCallback((msg: string) => {
    setNoticeMsg(null);
    setErrorMsg(msg);
  }, []);

  const loadDirectoryData = useCallback(async () => {
    if (!firebaseUser) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const [dirRows, ctrlMap, roleRows] = await Promise.all([
        canViewUsers
          ? loadAdminUserDirectory(firebaseUser).catch(() => [] as UserDirectoryItem[])
          : Promise.resolve([] as UserDirectoryItem[]),
        canViewUsers || canSuspendUsers
          ? loadAdminUserControls(firebaseUser).catch(() => ({} as Record<string, AdminControlRow>))
          : Promise.resolve({} as Record<string, AdminControlRow>),
        loadAdminRoles(firebaseUser).catch(() => [] as AdminRoleEntry[]),
      ]);
      setUsers(dirRows);
      setControlsByUid(ctrlMap);
      setRoles(roleRows);
    } catch (err) {
      showError(
        err instanceof Error
          ? err.message
          : 'Unable to load admin data. Confirm your email is verified and Firestore rules are deployed.'
      );
    } finally {
      setLoading(false);
    }
  }, [firebaseUser, canViewUsers, canSuspendUsers, showError]);

  const loadAuditData = useCallback(async () => {
    if (!firebaseUser) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const firestorePromise = loadAdminAuditLogs(firebaseUser)
        .then((rows) => rows.map((r) => ({ ...r, source: 'firestore' as const })))
        .catch(() => [] as CombinedAuditLogEntry[]);

      const serverPromise =
        isSuperAdmin && getAuthHeaders
          ? getAuthHeaders()
              .then((headers) => fetch('/api/admin/audit', { headers }))
              .then((res) => (res.ok ? res.json() : null))
              .then((data) =>
                Array.isArray(data?.logs)
                  ? (data.logs as CombinedAuditLogEntry[]).map((r) => ({
                      ...r,
                      source: 'server' as const,
                    }))
                  : []
              )
              .catch(() => [] as CombinedAuditLogEntry[])
          : Promise.resolve([] as CombinedAuditLogEntry[]);

      const [fsLogs, srvLogs] = await Promise.all([firestorePromise, serverPromise]);
      const merged = [...srvLogs, ...fsLogs].sort((a, b) => b.createdAtMs - a.createdAtMs);
      setAuditLogs(merged);
    } catch {
      showError('Unable to load audit logs. Ensure Firestore rules are deployed.');
    } finally {
      setLoading(false);
    }
  }, [firebaseUser, isSuperAdmin, getAuthHeaders, showError]);

  const loadOperationsData = useCallback(async () => {
    if (!firebaseUser) return;
    try {
      const settingsDoc = await loadAdminPlatformSettings();
      setPlatformDraft(settingsDoc);
    } catch {
      // Keep defaults
    }

    if (!isSuperAdmin || !getAuthHeaders) {
      setServerStatus(null);
      setServerStatusError(
        isSuperAdmin ? null : 'Live server diagnostics are restricted to the primary Super Admin.'
      );
      return;
    }

    setServerStatusLoading(true);
    setServerStatusError(null);
    try {
      const headers = await getAuthHeaders();
      const res = await fetch('/api/admin/status', { headers });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || 'Unable to fetch server status.');
      }
      setServerStatus(data as ServerAdminStatus);
    } catch (err) {
      setServerStatusError(err instanceof Error ? err.message : 'Unable to reach admin status API.');
    } finally {
      setServerStatusLoading(false);
    }
  }, [firebaseUser, isSuperAdmin, getAuthHeaders]);

  useEffect(() => {
    void loadDirectoryData();
  }, [loadDirectoryData]);

  useEffect(() => {
    if (subTab === 'audit') {
      void loadAuditData();
    } else if (subTab === 'operations') {
      void loadOperationsData();
    }
  }, [subTab, loadAuditData, loadOperationsData]);

  const filteredUsers = useMemo(
    () => filterAdminUsers(users, controlsByUid, adminRoleUids, searchQuery, userFilter),
    [users, controlsByUid, adminRoleUids, searchQuery, userFilter]
  );

  const stats = useMemo(() => {
    const verified = users.filter((u) => u.emailVerified).length;
    const unverified = users.length - verified;
    const suspended = users.filter((u) => controlsByUid[u.uid]?.suspended === true).length;
    return {
      total: users.length,
      verified,
      unverified,
      suspended,
      delegatedAdmins: roles.length,
    };
  }, [users, controlsByUid, roles]);

  const filteredAuditLogs = useMemo(
    () =>
      filterAuditLogs(auditLogs, {
        searchQuery: auditSearch,
        category: auditCategory,
        source: auditSource,
      }),
    [auditLogs, auditSearch, auditCategory, auditSource]
  );

  const auditStats = useMemo(() => {
    return {
      total: auditLogs.length,
      roleChanges: auditLogs.filter((l) => getAuditCategory(l.action) === 'roles').length,
      moderation: auditLogs.filter((l) => getAuditCategory(l.action) === 'moderation').length,
      serverVerified: auditLogs.filter((l) => l.source === 'server').length,
    };
  }, [auditLogs]);

  const assignableUsers = useMemo(
    () =>
      users.filter(
        (u) => !isSuperAdminEmail(u.email) && !adminRoleUids.has(u.uid) && u.uid !== actorUid
      ),
    [users, adminRoleUids, actorUid]
  );

  const handleDeleteUser = async (target: UserDirectoryItem) => {
    if (!firebaseUser || !canDeleteUsers) {
      showError('Delete Records permission is required.');
      return;
    }
    const guard = canDeleteTargetUser({
      actorUid,
      actorEmail,
      targetUid: target.uid,
      targetEmail: target.email,
    });
    if (!guard.allowed) {
      showError(guard.reason || 'Deletion blocked.');
      return;
    }

    setBusyKey(`del:${target.uid}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await deleteAdminUserDirectoryEntry(firebaseUser, { uid: target.uid, email: target.email });
      setUsers((prev) => prev.filter((u) => u.uid !== target.uid));
      setControlsByUid((prev) => {
        const next = { ...prev };
        delete next[target.uid];
        return next;
      });
      setConfirmDeleteUid(null);
      showNotice(`Removed directory record for ${target.email || target.uid}.`);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not delete user record.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleBulkDeleteUnverified = async () => {
    if (!firebaseUser) return;
    const candidates = users.filter(
      (u) =>
        !u.emailVerified &&
        canDeleteTargetUser({
          actorUid,
          actorEmail,
          targetUid: u.uid,
          targetEmail: u.email,
        }).allowed
    );
    if (candidates.length === 0) {
      setConfirmBulkUnverified(false);
      showNotice('No deletable unverified accounts found.');
      return;
    }

    setBusyKey('bulk_unverified');
    setErrorMsg(null);
    setNoticeMsg(null);
    let removed = 0;
    const removedIds = new Set<string>();
    try {
      for (const candidate of candidates) {
        await deleteAdminUserDirectoryEntry(
          firebaseUser,
          { uid: candidate.uid, email: candidate.email },
          true
        );
        removedIds.add(candidate.uid);
        removed += 1;
      }
      await writeAdminAuditLog(firebaseUser, {
        action: 'BULK_UNVERIFIED_DELETED',
        targetUid: 'bulk',
        targetEmail: '',
        details: `Removed ${removed} unverified user directory record(s).`,
      });
      setUsers((prev) => prev.filter((u) => !removedIds.has(u.uid)));
      setConfirmBulkUnverified(false);
      showNotice(`Deleted ${removed} unverified directory record${removed === 1 ? '' : 's'}.`);
    } catch (err) {
      if (removedIds.size > 0) {
        setUsers((prev) => prev.filter((u) => !removedIds.has(u.uid)));
      }
      showError(
        err instanceof Error
          ? `Deleted ${removed} before error: ${err.message}`
          : 'Bulk cleanup stopped early due to an error.'
      );
    } finally {
      setBusyKey(null);
    }
  };

  const handleToggleSuspend = async (
    target: UserDirectoryItem,
    nextSuspended: boolean,
    note: string
  ) => {
    if (!firebaseUser) return;
    if (nextSuspended) {
      const guard = canSuspendTargetUser({
        actorUid,
        actorEmail,
        targetUid: target.uid,
        targetEmail: target.email,
      });
      if (!guard.allowed) {
        showError(guard.reason || 'Cannot suspend this user.');
        return;
      }
    }

    setBusyKey(`susp:${target.uid}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const updated = await setAdminUserSuspended(
        firebaseUser,
        { uid: target.uid, email: target.email },
        nextSuspended,
        sanitizeAdminNote(note, 500)
      );
      if (isSuperAdmin && getAuthHeaders) {
        const headers = await getAuthHeaders();
        await fetch('/api/admin/users/suspend', {
          method: 'POST',
          headers: { ...headers, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            targetUid: target.uid,
            targetEmail: target.email,
            suspended: nextSuspended,
            note: sanitizeAdminNote(note, 500),
          }),
        }).then(async (res) => {
          if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            throw new Error(errData.error || 'Server suspension sync failed.');
          }
        });
      }
      setControlsByUid((prev) => ({ ...prev, [target.uid]: updated }));
      setEditingControlUid(null);
      setControlNoteDraft('');
      showNotice(
        nextSuspended
          ? isSuperAdmin
            ? `Suspended ${target.email || target.uid} across Firestore, UI, and backend APIs (active sessions revoked).`
            : `Suspended ${target.email || target.uid} in Firestore and workspace UI.`
          : `Restored access for ${target.email || target.uid}.`
      );
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Unable to update suspension status.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevokeSessions = async (target: UserDirectoryItem) => {
    if (!firebaseUser || !isSuperAdmin || !getAuthHeaders) {
      showError('Instant session revocation requires the primary Super Admin.');
      return;
    }
    setBusyKey(`rev:${target.uid}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const headers = await getAuthHeaders();
      const res = await fetch('/api/admin/users/revoke-tokens', {
        method: 'POST',
        headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify({ targetUid: target.uid, targetEmail: target.email }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || 'Could not revoke sessions.');
      }
      showNotice(`Revoked all active API sessions for ${target.email || target.uid}. They must sign in again.`);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not revoke sessions.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleResetTokens = async (targetUid: string, targetEmail: string) => {
    if (!firebaseUser || !isSuperAdmin || !getAuthHeaders) {
      showError('Token ledger resets require the primary Super Admin.');
      return;
    }

    setBusyKey(`tok:${targetUid}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const headers = await getAuthHeaders();
      const res = await fetch('/api/admin/tokens/reset', {
        method: 'POST',
        headers: {
          ...headers,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ targetUid, targetEmail, scope: 'both' }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || 'Token reset failed.');
      }
      // Server records the authoritative immutable audit entry atomically.
      if (targetUid === firebaseUser.uid) {
        onRefreshOwnTokenUsage?.();
      }
      if (subTab === 'operations') {
        void loadOperationsData();
      }
      showNotice(`Reset daily and monthly token usage for ${targetEmail || targetUid}.`);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not reset token quota.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleExportCsv = () => {
    const csv = exportUsersToCsv(filteredUsers, controlsByUid, adminRoleUids);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `nexus-users-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showNotice(`Exported ${filteredUsers.length} account record(s) to CSV.`);
  };

  const handleExportAuditCsv = () => {
    const csv = exportAuditLogsToCsv(filteredAuditLogs);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `nexus-audit-log-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showNotice(`Exported ${filteredAuditLogs.length} audit event(s) to CSV.`);
  };

  const handleGrantAdmin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!firebaseUser || !isSuperAdmin) return;
    if (!hasAnyDelegatedPermission(newAdminPerms)) {
      showError('Enable at least one permission before granting a role.');
      return;
    }
    setBusyKey('grant_admin');
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const added = await grantAdminRole(
        firebaseUser,
        newAdminUid,
        newAdminEmail,
        newAdminRole,
        newAdminPerms
      );
      setRoles((prev) => [added, ...prev.filter((r) => r.uid !== added.uid)]);
      setNewAdminUid('');
      setNewAdminEmail('');
      setNewAdminRole('moderator');
      setNewAdminPerms({ ...ADMIN_ROLE_PRESETS.moderator.permissions });
      showNotice(
        `Assigned ${formatRoleLabel(added.role)} role to ${added.email} (${summarizePermissions(added.permissions)}).`
      );
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Unable to grant admin role.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveRolePermissions = async (role: AdminRoleEntry) => {
    if (!firebaseUser || !isSuperAdmin) return;
    const guard = canUpdateAdminRole({
      actorUid,
      actorEmail,
      targetUid: role.uid,
      targetEmail: role.email,
      permissions: editingRolePerms,
    });
    if (!guard.allowed) {
      showError(guard.reason || 'Unable to update role.');
      return;
    }

    setBusyKey(`edit_role:${role.uid}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const updated = await updateAdminRolePermissions(
        firebaseUser,
        role,
        editingRoleId,
        editingRolePerms
      );
      setRoles((prev) => prev.map((r) => (r.uid === updated.uid ? updated : r)));
      setEditingRoleUid(null);
      showNotice(
        `Updated ${updated.email} to ${formatRoleLabel(updated.role)} (${summarizePermissions(updated.permissions)}).`
      );
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Unable to update role permissions.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleRevokeAdmin = async (role: AdminRoleEntry) => {
    if (!firebaseUser || !isSuperAdmin) return;
    const guard = canRevokeAdminRole({
      actorEmail,
      targetUid: role.uid,
      targetEmail: role.email,
    });
    if (!guard.allowed) {
      showError(guard.reason || 'Revocation blocked.');
      return;
    }

    setBusyKey(`revoke:${role.uid}`);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await revokeAdminRole(firebaseUser, role.uid, role.email);
      setRoles((prev) => prev.filter((r) => r.uid !== role.uid));
      setConfirmRevokeUid(null);
      setEditingRoleUid((curr) => (curr === role.uid ? null : curr));
      showNotice(`Revoked admin privileges for ${role.email}.`);
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Unable to revoke admin role.');
    } finally {
      setBusyKey(null);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!firebaseUser) return;
    setSavingSettings(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const saved = await saveAdminPlatformSettings(firebaseUser, {
        signupsEnabled: platformDraft.signupsEnabled,
        maintenanceMode: platformDraft.maintenanceMode,
        maintenanceMessage: platformDraft.maintenanceMessage,
        defaultDailyTokens: platformDraft.defaultDailyTokens,
        defaultMonthlyTokens: platformDraft.defaultMonthlyTokens,
      });
      if (isSuperAdmin && getAuthHeaders) {
        const headers = await getAuthHeaders();
        await fetch('/api/admin/settings', {
          method: 'POST',
          headers: { ...headers, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            signupsEnabled: saved.signupsEnabled,
            maintenanceMode: saved.maintenanceMode,
            maintenanceMessage: saved.maintenanceMessage,
          }),
        }).then(async (res) => {
          if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            throw new Error(errData.error || 'Server settings sync failed.');
          }
        });
      }
      setPlatformDraft(saved);
      onPlatformSettingsChanged?.(saved);
      showNotice(
        isSuperAdmin
          ? 'Platform operational settings saved and synced to the server.'
          : 'Platform settings saved to Firestore.'
      );
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Could not save platform settings.');
    } finally {
      setSavingSettings(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {/* Header & Role Context */}
      <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-title text-base font-semibold text-on-surface flex items-center gap-2">
              <span className="material-symbols-outlined text-[20px] text-primary" aria-hidden="true">
                admin_panel_settings
              </span>
              Admin Console
            </h2>
            <p className="text-xs text-on-surface-variant mt-1">
              Manage user records, account suspensions, delegated privileges, platform controls, and immutable audit logs.
            </p>
          </div>
          <div className="text-right">
            <div className="font-mono text-[11px] uppercase tracking-wider text-primary">
              {isSuperAdmin
                ? 'Primary Super Admin'
                : effectiveProfile.isLegacyRole
                ? 'Legacy Role (Read-Limited)'
                : formatRoleLabel(effectiveProfile.role)}
            </div>
            <div className="text-xs text-on-surface-variant mt-0.5">{actorEmail}</div>
          </div>
        </div>

        {/* Sub-navigation */}
        <div
          role="tablist"
          aria-label="Admin console sections"
          className="flex flex-wrap gap-1.5 border-t border-outline-variant/60 pt-3"
        >
          {visibleTabs.map((tab) => {
            const active = subTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => {
                  setSubTab(tab.id);
                  setErrorMsg(null);
                  setNoticeMsg(null);
                }}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors ${
                  active
                    ? 'bg-primary-container text-on-primary-container'
                    : 'bg-surface-container-low text-on-surface-variant border border-outline-variant/70 hover:text-on-surface hover:bg-surface-container-high'
                }`}
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  {tab.icon}
                </span>
                {tab.label}
              </button>
            );
          })}
        </div>
      </section>

      {errorMsg && (
        <div
          role="alert"
          className="p-3 rounded-lg bg-error-container/40 border border-error/40 text-xs text-on-error-container flex items-start justify-between gap-3"
        >
          <span>{errorMsg}</span>
          <button
            type="button"
            onClick={() => setErrorMsg(null)}
            className="text-on-error-container/80 hover:text-on-error-container shrink-0"
            aria-label="Dismiss error"
          >
            ✕
          </button>
        </div>
      )}

      {noticeMsg && (
        <div
          role="status"
          className="p-3 rounded-lg bg-surface-container-high border border-primary/40 text-xs text-on-surface flex items-start justify-between gap-3"
        >
          <span>{noticeMsg}</span>
          <button
            type="button"
            onClick={() => setNoticeMsg(null)}
            className="text-on-surface-variant hover:text-on-surface shrink-0"
            aria-label="Dismiss notice"
          >
            ✕
          </button>
        </div>
      )}

      {/* ---------------- USERS TAB ---------------- */}
      {subTab === 'users' && canViewUsers && (
        <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {[
              { label: 'Total Accounts', value: stats.total },
              { label: 'Verified', value: stats.verified },
              { label: 'Suspended', value: stats.suspended },
              { label: 'Delegated Admins', value: stats.delegatedAdmins },
            ].map((item) => (
              <div
                key={item.label}
                className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80"
              >
                <div className="text-[11px] text-on-surface-variant">{item.label}</div>
                <div className="font-mono text-xl font-semibold text-on-surface tabular-nums mt-0.5">
                  {item.value}
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="relative flex-1 min-w-[200px]">
              <span
                className="material-symbols-outlined text-[16px] text-on-surface-variant absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              >
                search
              </span>
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search name, email, or UID…"
                aria-label="Search registered users"
                className="w-full pl-8 pr-3 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface placeholder:text-on-surface-variant/70 focus:outline-none focus:border-primary"
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleExportCsv}
                disabled={filteredUsers.length === 0}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface hover:bg-surface-container-high disabled:opacity-50"
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  download
                </span>
                Export CSV
              </button>

              {canDeleteUsers && stats.unverified > 0 && !confirmBulkUnverified && (
                <button
                  type="button"
                  disabled={busyKey !== null}
                  onClick={() => setConfirmBulkUnverified(true)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-warning hover:bg-surface-container-high disabled:opacity-50"
                >
                  Clean Unverified ({stats.unverified})
                </button>
              )}

              {confirmBulkUnverified && (
                <div className="inline-flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={busyKey === 'bulk_unverified'}
                    onClick={() => void handleBulkDeleteUnverified()}
                    className="px-2.5 py-1.5 rounded-md bg-error text-on-error text-xs font-medium disabled:opacity-60"
                  >
                    {busyKey === 'bulk_unverified' ? 'Deleting…' : `Confirm (${stats.unverified})`}
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmBulkUnverified(false)}
                    className="px-2 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface-variant"
                  >
                    Cancel
                  </button>
                </div>
              )}

              <button
                type="button"
                disabled={loading || !firebaseUser}
                onClick={() => void loadDirectoryData()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs font-medium text-on-surface hover:bg-surface-container-high disabled:opacity-60"
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  refresh
                </span>
                {loading ? 'Refreshing…' : 'Refresh'}
              </button>
            </div>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'verified', label: 'Verified' },
                { id: 'unverified', label: 'Unverified' },
                { id: 'suspended', label: 'Suspended' },
                { id: 'admins', label: 'Admins' },
              ] as Array<{ id: AdminUserFilter; label: string }>
            ).map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => setUserFilter(f.id)}
                className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors border ${
                  userFilter === f.id
                    ? 'bg-surface-container-highest border-primary/50 text-on-surface'
                    : 'bg-surface-container-low border-outline-variant/60 text-on-surface-variant hover:text-on-surface'
                }`}
              >
                {f.label}
              </button>
            ))}
          </div>

          {loading && users.length === 0 ? (
            <p className="text-xs text-on-surface-variant py-6">Loading registered accounts…</p>
          ) : filteredUsers.length === 0 ? (
            <p className="text-xs text-on-surface-variant py-6">
              {users.length === 0
                ? 'No user records yet. Accounts appear here as users sign up or sign in.'
                : 'No users match the current search or filter.'}
            </p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-outline-variant/70">
              <table className="w-full text-left text-xs">
                <thead className="bg-surface-container-low text-on-surface-variant border-b border-outline-variant/70">
                  <tr>
                    <th className="px-3 py-2.5 font-medium">Account</th>
                    <th className="px-3 py-2.5 font-medium">Provider</th>
                    <th className="px-3 py-2.5 font-medium">Status</th>
                    <th className="px-3 py-2.5 font-medium">Last Active</th>
                    <th className="px-3 py-2.5 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant/50">
                  {filteredUsers.map((u) => {
                    const ctrl = controlsByUid[u.uid];
                    const isSuspended = ctrl?.suspended === true;
                    const isTargetSuperAdmin = isSuperAdminEmail(u.email);
                    const isTargetDelegatedAdmin = adminRoleUids.has(u.uid);
                    const peerAdminLocked = !isSuperAdmin && isTargetDelegatedAdmin;
                    const deleteGuard = peerAdminLocked
                      ? { allowed: false, reason: 'Only the primary Super Admin can remove delegated admins.' }
                      : canDeleteTargetUser({
                          actorUid,
                          actorEmail,
                          targetUid: u.uid,
                          targetEmail: u.email,
                        });
                    const suspendGuard = peerAdminLocked
                      ? { allowed: false, reason: 'Only the primary Super Admin can suspend delegated admins.' }
                      : canSuspendTargetUser({
                          actorUid,
                          actorEmail,
                          targetUid: u.uid,
                          targetEmail: u.email,
                        });
                    const isConfirmingDel = confirmDeleteUid === u.uid;
                    const isEditingNote = editingControlUid === u.uid;

                    return (
                      <React.Fragment key={u.uid}>
                        <tr className="bg-surface-container hover:bg-surface-container-high/40 align-top">
                          <td className="px-3 py-2.5">
                            <div className="font-medium text-on-surface flex items-center gap-1.5">
                              <span>{u.displayName}</span>
                              {isTargetSuperAdmin && (
                                <span
                                  title="Primary Super Admin (Protected)"
                                  className="material-symbols-outlined text-[14px] text-primary"
                                  aria-label="Primary Super Admin"
                                >
                                  verified_user
                                </span>
                              )}
                              {!isTargetSuperAdmin && isTargetDelegatedAdmin && (
                                <span className="font-mono text-[10px] uppercase tracking-wide text-primary">
                                  {formatRoleLabel(rolesByUid[u.uid]?.role)}
                                </span>
                              )}
                            </div>
                            <div className="text-on-surface-variant">{u.email}</div>
                            <div className="font-mono text-[10px] text-on-surface-variant/70 mt-0.5 select-all">
                              {u.uid}
                            </div>
                            {ctrl?.note && (
                              <div className="text-[11px] text-on-surface-variant/90 mt-1 italic">
                                Note: {ctrl.note}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 text-on-surface-variant whitespace-nowrap">
                            {providerLabel(u.provider)}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            <div className="flex flex-col gap-0.5">
                              <span className={u.emailVerified ? 'text-success' : 'text-warning'}>
                                {u.emailVerified ? 'Verified' : 'Unverified'}
                              </span>
                              {isSuspended && (
                                <span className="font-mono text-[10px] uppercase tracking-wide text-error">
                                  Suspended
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-3 py-2.5 text-on-surface-variant whitespace-nowrap tabular-nums">
                            {u.lastLoginAtMs ? new Date(u.lastLoginAtMs).toLocaleString() : '—'}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap text-right">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {isSuperAdmin && (
                                <button
                                  type="button"
                                  disabled={busyKey === `tok:${u.uid}`}
                                  onClick={() => void handleResetTokens(u.uid, u.email)}
                                  title="Reset server daily & monthly token usage"
                                  className="px-2 py-1 rounded bg-surface-container-low border border-outline-variant text-[11px] text-on-surface hover:bg-surface-container-high disabled:opacity-50"
                                >
                                  {busyKey === `tok:${u.uid}` ? 'Resetting…' : 'Reset Tokens'}
                                </button>
                              )}

                              {isSuperAdmin && suspendGuard.allowed && (
                                <button
                                  type="button"
                                  disabled={busyKey === `rev:${u.uid}`}
                                  onClick={() => void handleRevokeSessions(u)}
                                  title="Immediately invalidate existing API tokens for this user"
                                  className="px-2 py-1 rounded bg-surface-container-low border border-outline-variant text-[11px] text-on-surface hover:bg-surface-container-high disabled:opacity-50"
                                >
                                  {busyKey === `rev:${u.uid}` ? 'Revoking…' : 'Revoke'}
                                </button>
                              )}

                              {canSuspendUsers && suspendGuard.allowed ? (
                                <button
                                  type="button"
                                  disabled={busyKey === `susp:${u.uid}`}
                                  onClick={() => {
                                    if (isSuspended) {
                                      void handleToggleSuspend(u, false, '');
                                    } else {
                                      setEditingControlUid(isEditingNote ? null : u.uid);
                                      setControlNoteDraft(ctrl?.note || '');
                                      setConfirmDeleteUid(null);
                                    }
                                  }}
                                  className={`px-2 py-1 rounded border text-[11px] disabled:opacity-50 ${
                                    isSuspended
                                      ? 'bg-surface-container-low border-primary/40 text-primary hover:bg-surface-container-high'
                                      : 'bg-surface-container-low border-outline-variant text-warning hover:bg-surface-container-high'
                                  }`}
                                >
                                  {isSuspended ? 'Restore' : 'Suspend'}
                                </button>
                              ) : canSuspendUsers ? (
                                <span
                                  className="inline-flex items-center gap-1 px-2 py-1 text-[11px] text-on-surface-variant/70"
                                  title={suspendGuard.reason}
                                >
                                  <span className="material-symbols-outlined text-[13px]" aria-hidden="true">
                                    lock
                                  </span>
                                  Protected
                                </span>
                              ) : null}

                              {canDeleteUsers && deleteGuard.allowed && !isConfirmingDel && (
                                <button
                                  type="button"
                                  disabled={busyKey === `del:${u.uid}`}
                                  onClick={() => {
                                    setConfirmDeleteUid(u.uid);
                                    setEditingControlUid(null);
                                  }}
                                  className="px-2 py-1 rounded bg-surface-container-low border border-error/40 text-[11px] text-error hover:bg-error-container/30 disabled:opacity-50"
                                >
                                  Delete
                                </button>
                              )}

                              {canDeleteUsers && deleteGuard.allowed && isConfirmingDel && (
                                <>
                                  <button
                                    type="button"
                                    disabled={busyKey === `del:${u.uid}`}
                                    onClick={() => void handleDeleteUser(u)}
                                    className="px-2 py-1 rounded bg-error text-on-error text-[11px] font-medium disabled:opacity-60"
                                  >
                                    {busyKey === `del:${u.uid}` ? 'Deleting…' : 'Confirm'}
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteUid(null)}
                                    className="px-2 py-1 rounded bg-surface-container-low border border-outline-variant text-[11px] text-on-surface-variant"
                                  >
                                    Cancel
                                  </button>
                                </>
                              )}

                              {!isSuperAdmin && !canSuspendUsers && !canDeleteUsers && (
                                <span className="text-[11px] text-on-surface-variant/70 px-2">
                                  Read-only
                                </span>
                              )}
                            </div>
                          </td>
                        </tr>

                        {isEditingNote && (
                          <tr className="bg-surface-container-low">
                            <td colSpan={5} className="px-3 py-3">
                              <div className="flex flex-wrap items-center gap-2">
                                <input
                                  type="text"
                                  maxLength={500}
                                  value={controlNoteDraft}
                                  onChange={(e) => setControlNoteDraft(e.target.value)}
                                  placeholder="Optional reason for suspending this account (shown to the user)…"
                                  className="flex-1 min-w-[220px] px-2.5 py-1.5 rounded-md bg-surface-container border border-outline-variant text-xs text-on-surface focus:outline-none focus:border-primary"
                                />
                                <button
                                  type="button"
                                  disabled={busyKey === `susp:${u.uid}`}
                                  onClick={() => void handleToggleSuspend(u, true, controlNoteDraft)}
                                  className="px-3 py-1.5 rounded-md bg-error text-on-error text-xs font-medium disabled:opacity-60"
                                >
                                  {busyKey === `susp:${u.uid}` ? 'Suspending…' : 'Confirm Suspend'}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setEditingControlUid(null);
                                    setControlNoteDraft('');
                                  }}
                                  className="px-2.5 py-1.5 rounded-md bg-surface-container border border-outline-variant text-xs text-on-surface-variant"
                                >
                                  Cancel
                                </button>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          <p className="text-[11px] text-on-surface-variant leading-relaxed flex items-start gap-1.5 border-t border-outline-variant/60 pt-3">
            <span className="material-symbols-outlined text-[15px] text-primary shrink-0 mt-0.5" aria-hidden="true">
              info
            </span>
            <span>
              Deleting a record here removes the user from the Firestore directory and clears their admin control record. To permanently remove their sign-in credentials (email/password or OAuth login), delete the user under{' '}
              <span className="text-on-surface font-medium">
                Firebase Console → Authentication → Users
              </span>
              . Passwords are never stored in Firestore.
            </span>
          </p>
        </section>
      )}

      {/* ---------------- PRIVILEGES TAB ---------------- */}
      {subTab === 'privileges' && (
        <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-5">
          <div>
            <h3 className="font-title text-sm font-semibold text-on-surface">
              Primary Super Admin
            </h3>
            <div className="mt-2 p-3.5 rounded-lg bg-surface-container-low border border-primary/40 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-sm font-medium text-on-surface">{SUPER_ADMIN_EMAIL}</div>
                <div className="text-xs text-on-surface-variant mt-0.5">
                  Protected root administrator — holds all permissions plus role delegation, server token resets, and instant session revocation.
                </div>
              </div>
              <span className="inline-flex items-center gap-1 font-mono text-[11px] uppercase tracking-wider text-primary">
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  lock
                </span>
                Immutable
              </span>
            </div>
          </div>

          {!isSuperAdmin && (
            <div className="p-3.5 rounded-lg bg-surface-container-low border border-outline-variant">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-medium text-on-surface">
                    Your Effective Role:{' '}
                    <span className="text-primary">
                      {effectiveProfile.isLegacyRole
                        ? 'Legacy Role (upgrade required)'
                        : formatRoleLabel(effectiveProfile.role)}
                    </span>
                  </div>
                  <div className="text-[11px] text-on-surface-variant mt-0.5">
                    {summarizePermissions(effectiveProfile.permissions)}
                  </div>
                </div>
              </div>
              {effectiveProfile.isLegacyRole && (
                <p className="text-[11px] text-warning mt-2">
                  Your role record predates granular permissions. Ask the primary Super Admin to assign an explicit role preset so Firestore rules grant access.
                </p>
              )}
            </div>
          )}

          {/* Role Preset Reference Matrix */}
          <div className="border-t border-outline-variant/60 pt-4">
            <h3 className="font-title text-sm font-semibold text-on-surface">
              Role Permission Matrix
            </h3>
            <p className="text-xs text-on-surface-variant mt-0.5">
              Enforced strictly in Firestore security rules. Delegated roles can never assign roles, suspend peer admins, reset server token ledgers, or revoke API sessions.
            </p>
            <div className="mt-3 overflow-x-auto rounded-lg border border-outline-variant/70">
              <table className="w-full text-left text-xs">
                <thead className="bg-surface-container-low text-on-surface-variant border-b border-outline-variant/70">
                  <tr>
                    <th className="px-3 py-2 font-medium">Role</th>
                    {ALL_ADMIN_PERMISSION_KEYS.map((key) => (
                      <th key={key} className="px-2.5 py-2 font-medium text-center whitespace-nowrap">
                        {ADMIN_PERMISSION_META[key].label}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant/50">
                  <tr className="bg-surface-container">
                    <td className="px-3 py-2 font-medium text-primary whitespace-nowrap">Super Admin</td>
                    {ALL_ADMIN_PERMISSION_KEYS.map((key) => (
                      <td key={key} className="px-2.5 py-2 text-center text-primary">
                        ✓
                      </td>
                    ))}
                  </tr>
                  {(['moderator', 'support', 'operations', 'auditor'] as DelegatedAdminRoleId[]).map(
                    (presetId) => {
                      const preset = ADMIN_ROLE_PRESETS[presetId];
                      return (
                        <tr key={presetId} className="bg-surface-container">
                          <td className="px-3 py-2 font-medium text-on-surface whitespace-nowrap">
                            {preset.label}
                          </td>
                          {ALL_ADMIN_PERMISSION_KEYS.map((key) => (
                            <td
                              key={key}
                              className={`px-2.5 py-2 text-center ${
                                preset.permissions[key]
                                  ? 'text-success font-medium'
                                  : 'text-on-surface-variant/40'
                              }`}
                            >
                              {preset.permissions[key] ? '✓' : '—'}
                            </td>
                          ))}
                        </tr>
                      );
                    }
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="border-t border-outline-variant/60 pt-4">
            <h3 className="font-title text-sm font-semibold text-on-surface">
              Delegated Administrators
            </h3>
            <p className="text-xs text-on-surface-variant mt-0.5">
              Assign a preset role or customize exact permissions per account. Every grant, permission edit, and revocation is recorded permanently in the audit log.
            </p>

            {isSuperAdmin && (
              <form
                onSubmit={(e) => void handleGrantAdmin(e)}
                className="mt-3 p-4 rounded-lg bg-surface-container-low border border-outline-variant flex flex-col gap-3"
              >
                <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-end">
                  {assignableUsers.length > 0 && (
                    <div className="sm:col-span-12 flex flex-col gap-1">
                      <label htmlFor="admin-quick-pick" className="text-[11px] text-on-surface-variant">
                        Quick-select from Directory (optional)
                      </label>
                      <select
                        id="admin-quick-pick"
                        value=""
                        onChange={(e) => {
                          const picked = assignableUsers.find((u) => u.uid === e.target.value);
                          if (picked) {
                            setNewAdminUid(picked.uid);
                            setNewAdminEmail(picked.email);
                          }
                        }}
                        className="px-2.5 py-1.5 rounded-md bg-surface-container border border-outline-variant text-xs text-on-surface focus:outline-none focus:border-primary"
                      >
                        <option value="">Choose an existing user…</option>
                        {assignableUsers.map((u) => (
                          <option key={u.uid} value={u.uid}>
                            {u.displayName} ({u.email}){u.emailVerified ? '' : ' — unverified'}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}

                  <div className="sm:col-span-4 flex flex-col gap-1">
                    <label htmlFor="admin-uid" className="text-[11px] text-on-surface-variant">
                      User UID
                    </label>
                    <input
                      id="admin-uid"
                      type="text"
                      required
                      value={newAdminUid}
                      onChange={(e) => setNewAdminUid(e.target.value)}
                      placeholder="Firebase Auth UID"
                      className="px-2.5 py-1.5 rounded-md bg-surface-container border border-outline-variant text-xs font-mono text-on-surface focus:outline-none focus:border-primary"
                    />
                  </div>
                  <div className="sm:col-span-4 flex flex-col gap-1">
                    <label htmlFor="admin-email" className="text-[11px] text-on-surface-variant">
                      Verified Account Email
                    </label>
                    <input
                      id="admin-email"
                      type="email"
                      required
                      value={newAdminEmail}
                      onChange={(e) => setNewAdminEmail(e.target.value)}
                      placeholder="colleague@example.com"
                      className="px-2.5 py-1.5 rounded-md bg-surface-container border border-outline-variant text-xs text-on-surface focus:outline-none focus:border-primary"
                    />
                  </div>
                  <div className="sm:col-span-4 flex flex-col gap-1">
                    <label htmlFor="admin-role-preset" className="text-[11px] text-on-surface-variant">
                      Role Preset
                    </label>
                    <select
                      id="admin-role-preset"
                      value={newAdminRole}
                      onChange={(e) => {
                        const nextRole = e.target.value as DelegatedAdminRoleId;
                        setNewAdminRole(nextRole);
                        if (nextRole !== 'custom') {
                          setNewAdminPerms({ ...ADMIN_ROLE_PRESETS[nextRole].permissions });
                        }
                      }}
                      className="px-2.5 py-1.5 rounded-md bg-surface-container border border-outline-variant text-xs text-on-surface focus:outline-none focus:border-primary"
                    >
                      {(Object.keys(ADMIN_ROLE_PRESETS) as DelegatedAdminRoleId[]).map((id) => (
                        <option key={id} value={id}>
                          {ADMIN_ROLE_PRESETS[id].label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="border-t border-outline-variant/50 pt-3">
                  <div className="text-[11px] font-medium text-on-surface-variant mb-2">
                    Granular Permissions ({ADMIN_ROLE_PRESETS[newAdminRole].summary})
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                    {ALL_ADMIN_PERMISSION_KEYS.map((key) => {
                      const meta = ADMIN_PERMISSION_META[key];
                      const checked = newAdminPerms[key];
                      return (
                        <label
                          key={key}
                          className={`flex items-start gap-2 p-2.5 rounded-md border text-xs cursor-pointer transition-colors ${
                            checked
                              ? 'bg-surface-container border-primary/50 text-on-surface'
                              : 'bg-surface-container/60 border-outline-variant/70 text-on-surface-variant'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => {
                              const nextPerms: AdminPermissions = {
                                ...newAdminPerms,
                                [key]: !checked,
                              };
                              setNewAdminPerms(nextPerms);
                              setNewAdminRole(detectRoleFromPermissions(nextPerms));
                            }}
                            className="mt-0.5 accent-primary"
                          />
                          <div className="min-w-0">
                            <div className="font-medium flex items-center gap-1.5">
                              <span>{meta.label}</span>
                              {meta.risk === 'high' && (
                                <span className="font-mono text-[10px] uppercase text-error">
                                  High
                                </span>
                              )}
                            </div>
                            <div className="text-[11px] text-on-surface-variant mt-0.5">
                              {meta.description}
                            </div>
                          </div>
                        </label>
                      );
                    })}
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={busyKey === 'grant_admin' || !hasAnyDelegatedPermission(newAdminPerms)}
                    className="px-4 py-1.5 rounded-md bg-primary-container text-on-primary-container text-xs font-medium hover:opacity-90 disabled:opacity-60"
                  >
                    {busyKey === 'grant_admin' ? 'Assigning…' : `Assign ${formatRoleLabel(newAdminRole)} Role`}
                  </button>
                </div>
              </form>
            )}

            <div className="mt-3">
              {roles.length === 0 ? (
                <p className="text-xs text-on-surface-variant py-3">
                  No delegated administrators configured yet.
                </p>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-outline-variant/70">
                  <table className="w-full text-left text-xs">
                    <thead className="bg-surface-container-low text-on-surface-variant border-b border-outline-variant/70">
                      <tr>
                        <th className="px-3 py-2 font-medium">Account</th>
                        <th className="px-3 py-2 font-medium">Role</th>
                        <th className="px-3 py-2 font-medium">Permissions</th>
                        <th className="px-3 py-2 font-medium">Updated</th>
                        {isSuperAdmin && (
                          <th className="px-3 py-2 font-medium text-right">Actions</th>
                        )}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-outline-variant/50">
                      {roles.map((r) => {
                        const isEditing = editingRoleUid === r.uid;
                        return (
                          <React.Fragment key={r.uid}>
                            <tr className="bg-surface-container align-top">
                              <td className="px-3 py-2.5">
                                <div className="font-medium text-on-surface">{r.email}</div>
                                <div className="font-mono text-[10px] text-on-surface-variant/80 mt-0.5">
                                  {r.uid}
                                </div>
                              </td>
                              <td className="px-3 py-2.5 whitespace-nowrap">
                                <span
                                  className={`font-mono text-[10px] uppercase tracking-wider ${
                                    r.isLegacyRole ? 'text-warning' : 'text-primary'
                                  }`}
                                >
                                  {formatRoleLabel(r.role)}
                                </span>
                              </td>
                              <td className="px-3 py-2.5 text-on-surface-variant min-w-[200px]">
                                {r.isLegacyRole ? (
                                  <span className="text-warning text-[11px]">
                                    Legacy record — edit to assign explicit permissions
                                  </span>
                                ) : (
                                  summarizePermissions(r.permissions)
                                )}
                              </td>
                              <td className="px-3 py-2.5 text-on-surface-variant tabular-nums whitespace-nowrap">
                                <div>
                                  {r.updatedAtMs
                                    ? new Date(r.updatedAtMs).toLocaleDateString()
                                    : '—'}
                                </div>
                                <div className="text-[10px] text-on-surface-variant/75">
                                  by {r.updatedBy || r.grantedBy}
                                </div>
                              </td>
                              {isSuperAdmin && (
                                <td className="px-3 py-2.5 text-right whitespace-nowrap">
                                  <div className="inline-flex items-center gap-1.5">
                                    <button
                                      type="button"
                                      onClick={() => {
                                        if (isEditing) {
                                          setEditingRoleUid(null);
                                        } else {
                                          setEditingRoleUid(r.uid);
                                          setEditingRoleId(
                                            r.role === 'legacy' ? 'moderator' : r.role
                                          );
                                          setEditingRolePerms(
                                            r.isLegacyRole
                                              ? { ...ADMIN_ROLE_PRESETS.moderator.permissions }
                                              : { ...r.permissions }
                                          );
                                          setConfirmRevokeUid(null);
                                        }
                                      }}
                                      className="px-2 py-1 rounded bg-surface-container-low border border-outline-variant text-[11px] text-on-surface hover:bg-surface-container-high"
                                    >
                                      {isEditing ? 'Close' : 'Edit'}
                                    </button>
                                    {confirmRevokeUid === r.uid ? (
                                      <div className="inline-flex gap-1.5">
                                        <button
                                          type="button"
                                          disabled={busyKey === `revoke:${r.uid}`}
                                          onClick={() => void handleRevokeAdmin(r)}
                                          className="px-2 py-1 rounded bg-error text-on-error text-[11px] font-medium"
                                        >
                                          {busyKey === `revoke:${r.uid}` ? 'Revoking…' : 'Confirm'}
                                        </button>
                                        <button
                                          type="button"
                                          onClick={() => setConfirmRevokeUid(null)}
                                          className="px-2 py-1 rounded bg-surface-container-low border border-outline-variant text-[11px] text-on-surface-variant"
                                        >
                                          Cancel
                                        </button>
                                      </div>
                                    ) : (
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setConfirmRevokeUid(r.uid);
                                          setEditingRoleUid(null);
                                        }}
                                        className="px-2 py-1 rounded bg-surface-container-low border border-error/40 text-[11px] text-error hover:bg-error-container/30"
                                      >
                                        Revoke
                                      </button>
                                    )}
                                  </div>
                                </td>
                              )}
                            </tr>

                            {isSuperAdmin && isEditing && (
                              <tr className="bg-surface-container-low">
                                <td colSpan={5} className="px-3 py-3">
                                  <div className="flex flex-col gap-3">
                                    <div className="flex flex-wrap items-center justify-between gap-2">
                                      <div className="flex items-center gap-2">
                                        <label
                                          htmlFor={`edit-role-${r.uid}`}
                                          className="text-[11px] text-on-surface-variant"
                                        >
                                          Role Preset:
                                        </label>
                                        <select
                                          id={`edit-role-${r.uid}`}
                                          value={editingRoleId}
                                          onChange={(e) => {
                                            const nextId = e.target.value as DelegatedAdminRoleId;
                                            setEditingRoleId(nextId);
                                            if (nextId !== 'custom') {
                                              setEditingRolePerms({
                                                ...ADMIN_ROLE_PRESETS[nextId].permissions,
                                              });
                                            }
                                          }}
                                          className="px-2 py-1 rounded bg-surface-container border border-outline-variant text-xs text-on-surface"
                                        >
                                          {(
                                            Object.keys(ADMIN_ROLE_PRESETS) as DelegatedAdminRoleId[]
                                          ).map((id) => (
                                            <option key={id} value={id}>
                                              {ADMIN_ROLE_PRESETS[id].label}
                                            </option>
                                          ))}
                                        </select>
                                      </div>
                                      <div className="text-[11px] text-on-surface-variant">
                                        Editing privileges for <strong className="text-on-surface">{r.email}</strong>
                                      </div>
                                    </div>

                                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                                      {ALL_ADMIN_PERMISSION_KEYS.map((key) => {
                                        const meta = ADMIN_PERMISSION_META[key];
                                        const checked = editingRolePerms[key];
                                        return (
                                          <label
                                            key={key}
                                            className={`flex items-start gap-2 p-2 rounded border text-xs cursor-pointer ${
                                              checked
                                                ? 'bg-surface-container border-primary/50 text-on-surface'
                                                : 'bg-surface-container/60 border-outline-variant/60 text-on-surface-variant'
                                            }`}
                                          >
                                            <input
                                              type="checkbox"
                                              checked={checked}
                                              onChange={() => {
                                                const nextPerms: AdminPermissions = {
                                                  ...editingRolePerms,
                                                  [key]: !checked,
                                                };
                                                setEditingRolePerms(nextPerms);
                                                setEditingRoleId(detectRoleFromPermissions(nextPerms));
                                              }}
                                              className="mt-0.5 accent-primary"
                                            />
                                            <span>
                                              <span className="font-medium block">{meta.label}</span>
                                              <span className="text-[10px] text-on-surface-variant">
                                                {meta.description}
                                              </span>
                                            </span>
                                          </label>
                                        );
                                      })}
                                    </div>

                                    <div className="flex items-center justify-end gap-2">
                                      <button
                                        type="button"
                                        onClick={() => setEditingRoleUid(null)}
                                        className="px-3 py-1.5 rounded bg-surface-container border border-outline-variant text-xs text-on-surface-variant"
                                      >
                                        Cancel
                                      </button>
                                      <button
                                        type="button"
                                        disabled={
                                          busyKey === `edit_role:${r.uid}` ||
                                          !hasAnyDelegatedPermission(editingRolePerms)
                                        }
                                        onClick={() => void handleSaveRolePermissions(r)}
                                        className="px-3 py-1.5 rounded bg-primary-container text-on-primary-container text-xs font-medium disabled:opacity-60"
                                      >
                                        {busyKey === `edit_role:${r.uid}`
                                          ? 'Saving…'
                                          : 'Save Role Changes'}
                                      </button>
                                    </div>
                                  </div>
                                </td>
                              </tr>
                            )}
                          </React.Fragment>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>
        </section>
      )}

      {/* ---------------- OPERATIONS & SYSTEM TAB ---------------- */}
      {subTab === 'operations' && (canManageSettings || isSuperAdmin) && (
        <div className="flex flex-col gap-4">
          {/* Live Server Diagnostics */}
          <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-title text-sm font-semibold text-on-surface">
                  Server Health & Token Ledger
                </h3>
                <p className="text-xs text-on-surface-variant mt-0.5">
                  Read-only live operational status from the backend. No API keys or secrets are ever displayed here.
                </p>
              </div>
              {isSuperAdmin && (
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={busyKey === `tok:${actorUid}`}
                    onClick={() => void handleResetTokens(actorUid, actorEmail)}
                    className="px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface hover:bg-surface-container-high disabled:opacity-60"
                  >
                    {busyKey === `tok:${actorUid}` ? 'Resetting…' : 'Reset My Token Quota'}
                  </button>
                  <button
                    type="button"
                    disabled={serverStatusLoading}
                    onClick={() => void loadOperationsData()}
                    className="px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface hover:bg-surface-container-high disabled:opacity-60"
                  >
                    {serverStatusLoading ? 'Checking…' : 'Refresh'}
                  </button>
                </div>
              )}
            </div>

            {serverStatusError && (
              <p className="text-xs text-on-surface-variant">{serverStatusError}</p>
            )}

            {serverStatus && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Auth Policy</div>
                  <div className="font-mono text-xs font-medium text-on-surface mt-1">
                    {serverStatus.authPolicy}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Primary AI / Fallback</div>
                  <div className="text-xs font-medium mt-1 flex items-center gap-2">
                    <span className={serverStatus.providers.geminiConfigured ? 'text-success' : 'text-error'}>
                      Gemini {serverStatus.providers.geminiConfigured ? 'Ready' : 'Off'}
                    </span>
                    <span className="text-on-surface-variant">·</span>
                    <span className={serverStatus.providers.nvidiaConfigured ? 'text-success' : 'text-on-surface-variant'}>
                      Alt {serverStatus.providers.nvidiaConfigured ? 'Ready' : 'Off'}
                    </span>
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Voice TTS / Uptime</div>
                  <div className="text-xs font-medium mt-1 tabular-nums">
                    <span className={serverStatus.providers.ttsAvailable ? 'text-success' : 'text-warning'}>
                      {serverStatus.providers.ttsAvailable ? 'Ready' : 'Paused'}
                    </span>
                    <span className="text-on-surface-variant ml-2">
                      {formatDuration(serverStatus.uptimeSec)}
                    </span>
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Tracked Accounts</div>
                  <div className="font-mono text-base font-semibold text-on-surface tabular-nums mt-0.5">
                    {serverStatus.tokens.trackedAccounts}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Daily Tokens Used</div>
                  <div className="font-mono text-base font-semibold text-on-surface tabular-nums mt-0.5">
                    {serverStatus.tokens.totalDailyTokensUsed.toLocaleString()}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Monthly Tokens Used</div>
                  <div className="font-mono text-base font-semibold text-on-surface tabular-nums mt-0.5">
                    {serverStatus.tokens.totalMonthlyTokensUsed.toLocaleString()}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Active Reservations</div>
                  <div className="font-mono text-base font-semibold text-on-surface tabular-nums mt-0.5">
                    {serverStatus.tokens.activeReservations}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80">
                  <div className="text-[11px] text-on-surface-variant">Server Limits (Day / Mo)</div>
                  <div className="font-mono text-xs text-on-surface tabular-nums mt-1">
                    {serverStatus.tokens.config.dailyLimit.toLocaleString()} /{' '}
                    {serverStatus.tokens.config.monthlyAllowance.toLocaleString()}
                  </div>
                </div>
                {serverStatus.securityControls && (
                  <div className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80 col-span-2 sm:col-span-4 flex flex-wrap gap-x-6 gap-y-1 text-xs">
                    <span className="text-on-surface-variant">
                      Server-Blocked Suspended:{' '}
                      <strong className="font-mono text-on-surface tabular-nums">
                        {serverStatus.securityControls.suspendedCount}
                      </strong>
                    </span>
                    <span className="text-on-surface-variant">
                      Revoked Users:{' '}
                      <strong className="font-mono text-on-surface tabular-nums">
                        {serverStatus.securityControls.revokedUserCount}
                      </strong>
                    </span>
                    <span className="text-on-surface-variant">
                      Server Audit Entries:{' '}
                      <strong className="font-mono text-on-surface tabular-nums">
                        {serverStatus.securityControls.auditLogCount}
                      </strong>
                    </span>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Platform Operational Controls */}
          {canManageSettings && (
          <form
            onSubmit={(e) => void handleSaveSettings(e)}
            className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4"
          >
            <div>
              <h3 className="font-title text-sm font-semibold text-on-surface">
                Platform Operational Controls
              </h3>
              <p className="text-xs text-on-surface-variant mt-0.5">
                Stored in Firestore under <span className="font-mono">admin_settings/platform</span> (non-PII operational flags). Changes are logged automatically.
              </p>
            </div>

            <div className="flex items-center justify-between gap-4 py-2 border-t border-outline-variant/60">
              <div>
                <div className="text-sm font-medium text-on-surface">Allow New Sign-Ups</div>
                <div className="text-xs text-on-surface-variant mt-0.5">
                  Closes registration inside the Login screen immediately. For full provider-level blocking, also disable sign-in methods in Firebase Console.
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={platformDraft.signupsEnabled}
                onClick={() =>
                  setPlatformDraft((p) => ({ ...p, signupsEnabled: !p.signupsEnabled }))
                }
                className={`w-11 h-6 rounded-full p-0.5 transition-colors shrink-0 ${
                  platformDraft.signupsEnabled ? 'bg-primary-container' : 'bg-surface-container-highest'
                }`}
              >
                <span
                  className={`block w-5 h-5 rounded-full bg-on-primary-container transition-transform ${
                    platformDraft.signupsEnabled ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>

            <div className="flex items-center justify-between gap-4 py-2 border-t border-outline-variant/60">
              <div>
                <div className="text-sm font-medium text-on-surface">Maintenance Mode Banner</div>
                <div className="text-xs text-on-surface-variant mt-0.5">
                  Displays a prominent maintenance notice across the workspace for signed-in users.
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={platformDraft.maintenanceMode}
                onClick={() =>
                  setPlatformDraft((p) => ({ ...p, maintenanceMode: !p.maintenanceMode }))
                }
                className={`w-11 h-6 rounded-full p-0.5 transition-colors shrink-0 ${
                  platformDraft.maintenanceMode ? 'bg-warning' : 'bg-surface-container-highest'
                }`}
              >
                <span
                  className={`block w-5 h-5 rounded-full bg-on-primary-container transition-transform ${
                    platformDraft.maintenanceMode ? 'translate-x-5' : 'translate-x-0'
                  }`}
                />
              </button>
            </div>

            <div className="flex flex-col gap-1.5">
              <label htmlFor="maint-msg" className="text-xs text-on-surface-variant">
                Maintenance Banner Message (max 300 characters)
              </label>
              <input
                id="maint-msg"
                type="text"
                maxLength={300}
                value={platformDraft.maintenanceMessage}
                onChange={(e) =>
                  setPlatformDraft((p) => ({ ...p, maintenanceMessage: e.target.value }))
                }
                className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface focus:outline-none focus:border-primary"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="flex flex-col gap-1">
                <label htmlFor="ref-daily" className="text-xs text-on-surface-variant">
                  Daily Token Reference (100 – 5,000,000)
                </label>
                <input
                  id="ref-daily"
                  type="number"
                  min={100}
                  max={5_000_000}
                  value={platformDraft.defaultDailyTokens}
                  onChange={(e) =>
                    setPlatformDraft((p) => ({
                      ...p,
                      defaultDailyTokens: Number(e.target.value) || 25_000,
                    }))
                  }
                  className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-xs font-mono text-on-surface focus:outline-none focus:border-primary"
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="ref-monthly" className="text-xs text-on-surface-variant">
                  Monthly Token Reference (1,000 – 50,000,000)
                </label>
                <input
                  id="ref-monthly"
                  type="number"
                  min={1_000}
                  max={50_000_000}
                  value={platformDraft.defaultMonthlyTokens}
                  onChange={(e) =>
                    setPlatformDraft((p) => ({
                      ...p,
                      defaultMonthlyTokens: Number(e.target.value) || 100_000,
                    }))
                  }
                  className="px-3 py-2 rounded-md bg-surface-container-low border border-outline-variant text-xs font-mono text-on-surface focus:outline-none focus:border-primary"
                />
              </div>
            </div>
            <p className="text-[11px] text-on-surface-variant">
              Reference values are saved for operational tracking. Authoritative server enforcement uses <span className="font-mono">TOKEN_DAILY_LIMIT</span> and <span className="font-mono">TOKEN_MONTHLY_ALLOWANCE</span> environment variables.
            </p>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-outline-variant/60 pt-3">
              <div className="text-[11px] text-on-surface-variant">
                {platformDraft.updatedAtMs
                  ? `Last updated ${new Date(platformDraft.updatedAtMs).toLocaleString()} by ${platformDraft.updatedBy}`
                  : 'Using default platform settings'}
              </div>
              <button
                type="submit"
                disabled={savingSettings}
                className="px-4 py-2 rounded-md bg-primary-container text-on-primary-container text-xs font-medium hover:opacity-90 disabled:opacity-60"
              >
                {savingSettings ? 'Saving…' : 'Save Platform Settings'}
              </button>
            </div>
          </form>
          )}
        </div>
      )}

      {/* ---------------- AUDIT LOG TAB ---------------- */}
      {subTab === 'audit' && canViewAudit && (
        <section className="p-5 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="font-title text-sm font-semibold text-on-surface">
                Immutable Admin Audit Log
              </h3>
              <p className="text-xs text-on-surface-variant mt-0.5">
                Every role assignment, permission edit, deletion, suspension, session revocation, token reset, and settings update is permanently recorded. Audit logs cannot be edited or deleted.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={filteredAuditLogs.length === 0}
                onClick={handleExportAuditCsv}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface hover:bg-surface-container-high disabled:opacity-50"
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  download
                </span>
                Export CSV
              </button>
              <button
                type="button"
                disabled={loading}
                onClick={() => void loadAuditData()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs font-medium text-on-surface hover:bg-surface-container-high disabled:opacity-60"
              >
                <span className="material-symbols-outlined text-[15px]" aria-hidden="true">
                  refresh
                </span>
                {loading ? 'Loading…' : 'Refresh'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {[
              { label: 'Total Events', value: auditStats.total },
              { label: 'Role Changes', value: auditStats.roleChanges },
              { label: 'Moderation', value: auditStats.moderation },
              { label: 'Server-Verified', value: auditStats.serverVerified },
            ].map((item) => (
              <div
                key={item.label}
                className="p-3 rounded-lg bg-surface-container-low border border-outline-variant/80"
              >
                <div className="text-[11px] text-on-surface-variant">{item.label}</div>
                <div className="font-mono text-xl font-semibold text-on-surface tabular-nums mt-0.5">
                  {item.value}
                </div>
              </div>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[200px]">
              <span
                className="material-symbols-outlined text-[16px] text-on-surface-variant absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              >
                search
              </span>
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Search actor, target, action, or details…"
                aria-label="Search audit log"
                className="w-full pl-8 pr-3 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface placeholder:text-on-surface-variant/70 focus:outline-none focus:border-primary"
              />
            </div>

            <select
              aria-label="Filter audit source"
              value={auditSource}
              onChange={(e) => setAuditSource(e.target.value as 'all' | 'server' | 'firestore')}
              className="px-2.5 py-1.5 rounded-md bg-surface-container-low border border-outline-variant text-xs text-on-surface focus:outline-none focus:border-primary"
            >
              <option value="all">All Sources</option>
              <option value="server">Server</option>
              <option value="firestore">Firestore</option>
            </select>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'roles', label: 'Roles' },
                { id: 'moderation', label: 'Moderation' },
                { id: 'deletions', label: 'Deletions' },
                { id: 'sessions', label: 'Sessions & Tokens' },
                { id: 'settings', label: 'Settings' },
              ] as Array<{ id: AdminAuditCategory; label: string }>
            ).map((cat) => (
              <button
                key={cat.id}
                type="button"
                onClick={() => setAuditCategory(cat.id)}
                className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors border ${
                  auditCategory === cat.id
                    ? 'bg-surface-container-highest border-primary/50 text-on-surface'
                    : 'bg-surface-container-low border-outline-variant/60 text-on-surface-variant hover:text-on-surface'
                }`}
              >
                {cat.label}
              </button>
            ))}
          </div>

          {filteredAuditLogs.length === 0 ? (
            <p className="text-xs text-on-surface-variant py-6">
              {loading
                ? 'Loading audit entries…'
                : auditLogs.length === 0
                ? 'No administrative actions have been logged yet.'
                : 'No audit entries match the current search or filters.'}
            </p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-outline-variant/70">
              <table className="w-full text-left text-xs">
                <thead className="bg-surface-container-low text-on-surface-variant border-b border-outline-variant/70">
                  <tr>
                    <th className="px-3 py-2 font-medium">Time</th>
                    <th className="px-3 py-2 font-medium">Source</th>
                    <th className="px-3 py-2 font-medium">Action</th>
                    <th className="px-3 py-2 font-medium">Actor</th>
                    <th className="px-3 py-2 font-medium">Target</th>
                    <th className="px-3 py-2 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-outline-variant/50">
                  {filteredAuditLogs.map((log) => (
                    <tr key={log.id} className="bg-surface-container align-top">
                      <td className="px-3 py-2 text-on-surface-variant whitespace-nowrap tabular-nums">
                        {log.createdAtMs ? new Date(log.createdAtMs).toLocaleString() : '—'}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap font-mono text-[10px] uppercase tracking-wider">
                        <span className={log.source === 'server' ? 'text-primary' : 'text-on-surface-variant'}>
                          {log.source === 'server' ? 'Server' : 'Firestore'}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-medium text-on-surface whitespace-nowrap">
                        {formatAdminActionLabel(log.action)}
                      </td>
                      <td className="px-3 py-2 text-on-surface-variant whitespace-nowrap">
                        {log.actorEmail}
                      </td>
                      <td className="px-3 py-2 text-on-surface-variant whitespace-nowrap">
                        {log.targetEmail || log.targetUid || '—'}
                      </td>
                      <td className="px-3 py-2 text-on-surface-variant min-w-[180px]">
                        {log.details || '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
};
